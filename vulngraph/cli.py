import argparse
import json
from cvss import CVSS3, CVSS4
from . import intel, matching, merge, risk, sbom

def base_score(adv: dict):
    found = {s["type"]: s["score"] for s in adv.get("severity", [])}
    for kind, cls in (("CVSS_V3", CVSS3), ("CVSS_V4", CVSS4)):
        if kind in found:
            return float(cls(found[kind]).base_score)
    return None

def scan(bom: dict, advisories: list, kev=None, epss=None, criticality=0.5, nvd=None) -> dict:
    components, edges = sbom.parse(bom)
    routes, epss = sbom.paths(bom, edges), epss or {}
    findings, unchecked = [], []
    for ref, c in components.items():
        purl = c.get("purl")
        if reason := sbom.problem(purl):
            unchecked.append({"component": ref, "reason": reason})
            continue
        path = routes.get(ref)
        relation = "unknown" if not path else "direct" if len(path) == 2 else "transitive"
        for keys, members in merge.groups(advisories):
            sources = []
            for adv in members:
                state, why = matching.match(purl, adv)
                if state != "NOT_MAPPED":
                    sources.append({"advisory": adv["id"], "status": state, "evidence": why,
                                    "source": adv.get("source", "OSV"), "published": adv.get("published"),
                                    "fixed": matching.fixed_in(purl, adv),
                                    "text": f"{adv.get('summary') or ''} {adv.get('details') or ''}"[:2000], "cvss": base_score(adv),
                                    "references": [r["url"] for r in adv.get("references", [])]})
            if not sources:
                continue
            state = merge.status([s["status"] for s in sources])
            if state == "CONFIRMED_NOT_AFFECTED":
                continue
            cves = sorted(i for i in keys if i.startswith("CVE-"))
            probs = [epss[i][0] for i in cves if i in epss]
            scores = [s["cvss"] for s in sources if s["cvss"] is not None]
            records = {c: nvd[c] for c in cves if nvd and c in nvd}
            scores += [r["cvss"] for r in records.values() if r["cvss"] is not None]
            name = cves[0] if cves else min(keys)
            findings.append({
                "component": purl, "id": name, "aliases": sorted(keys - {name}),
                "status": state, "sources": sources, "nvd": records, "relation": relation, "path": path,
                **risk.score(max(scores, default=None),
                             None if kev is None or not cves else any(i in kev for i in cves),
                             max(probs, default=None), criticality, relation),
            })
    findings.sort(key=lambda f: -f["score"])
    return {"findings": findings, "unchecked": unchecked}

def main():
    ap = argparse.ArgumentParser(prog="vulngraph")
    ap.add_argument("sbom")
    ap.add_argument("--advisories", help="offline OSV-format JSON list")
    ap.add_argument("--criticality", type=float, default=0.5, help="0 to 1")
    args = ap.parse_args()
    with open(args.sbom) as f:
        bom = json.load(f)
    kev, epss, errors, nvd = None, {}, [], {}
    if args.advisories:
        with open(args.advisories) as f:
            advisories = json.load(f)
    else:
        advisories, kev, epss, errors, nvd = intel.gather(bom)
    print(json.dumps({**scan(bom, advisories, kev, epss, args.criticality, nvd), "errors": errors}, indent=2))

if __name__ == "__main__":
    main()
