"""GitHub Security Advisories (matching) and NVD (CVSS and CWE enrichment)."""
import os
import time
import httpx
from . import sbom

GITHUB = "https://api.github.com/advisories"
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
GH_ECOSYSTEMS = {"PyPI": "pip", "npm": "npm", "Maven": "maven", "Go": "go", "crates.io": "rust"}

def events(text: str) -> list[dict]:
    """Turn '>= 1.0, < 2.0' into OSV events. Anything else stays unevaluable."""
    out, start = [], "0"
    for part in text.split(","):
        op, _, version = part.strip().partition(" ")
        if op == ">=":
            start = version
        elif op == "<":
            out.append({"fixed": version})
        elif op == "<=":
            out.append({"last_affected": version})
        elif op == "=":
            start = version
            out.append({"last_affected": version})
        else:
            return [{"unsupported": text}]
    return [{"introduced": start}, *out]

def to_osv(a: dict) -> dict:
    names = {v: k for k, v in GH_ECOSYSTEMS.items()}
    severities = a.get("cvss_severities") or {}
    return {
        "id": a["ghsa_id"], "source": "GitHub", "withdrawn": a.get("withdrawn_at"), "published": a.get("published_at"),
        "summary": a.get("summary"), "details": a.get("description"),
        "aliases": [a["cve_id"]] if a.get("cve_id") else [],
        "severity": [{"type": kind, "score": vector} for kind, key in
                     (("CVSS_V3", "cvss_v3"), ("CVSS_V4", "cvss_v4"))
                     if (vector := (severities.get(key) or {}).get("vector_string"))],
        "references": [{"url": a["html_url"]}],
        "affected": [{
            "package": {"ecosystem": names.get(v["package"]["ecosystem"]), "name": v["package"]["name"]},
            "ranges": [{"type": "ECOSYSTEM", "events": events(v.get("vulnerable_version_range") or "")}],
        } for v in a.get("vulnerabilities", [])],
    }

def ghsa(http: httpx.Client, purls: list[str]) -> list[dict]:
    wanted: dict[str, list[str]] = {}
    for purl in purls:
        eco, name, version = sbom.identity(purl)
        wanted.setdefault(GH_ECOSYSTEMS[eco], []).append(f"{name}@{version}")
    headers = {"Accept": "application/vnd.github+json"}
    if token := os.getenv("GITHUB_TOKEN"):
        headers["Authorization"] = f"Bearer {token}"
    found = {}
    for eco, packages in wanted.items():
        for i in range(0, len(packages), 50):
            url, params = GITHUB, {"ecosystem": eco, "affects": ",".join(packages[i:i + 50]),
                                   "type": "reviewed", "per_page": 100}  # reviewed excludes malware
            while url:
                r = http.get(url, params=params, headers=headers)
                r.raise_for_status()
                found.update({a["ghsa_id"]: to_osv(a) for a in r.json()})
                url, params = r.links.get("next", {}).get("url"), None
    return list(found.values())

def nvd(http: httpx.Client, cves: list[str], pause=time.sleep) -> tuple[dict, list[str]]:
    key = os.getenv("NVD_API_KEY")
    limit, delay = (500, 0.7) if key else (50, 6.5)  # keeps within published rate limits
    out, errors = {}, []
    if len(cves) > limit:
        errors.append(f"NVD: {len(cves) - limit} CVEs not looked up")
    for n, cve in enumerate(cves[:limit]):
        if n:
            pause(delay)
        try:
            r = http.get(NVD, params={"cveId": cve}, headers={"apiKey": key} if key else {})
            r.raise_for_status()
            for item in r.json()["vulnerabilities"]:
                c = item["cve"]
                metrics = c.get("metrics", {})
                best = next((sorted(metrics[k], key=lambda m: m.get("type") != "Primary")[0]
                             for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40") if metrics.get(k)), None)
                out[cve] = {
                    "status": c.get("vulnStatus"),
                    "cvss": best and best["cvssData"]["baseScore"],
                    "vector": best and best["cvssData"]["vectorString"],
                    "cwes": sorted({d["value"] for w in c.get("weaknesses", []) for d in w["description"]}),
                    "description": next((d["value"] for d in c.get("descriptions", []) if d["lang"] == "en"), None),
                }
        except (httpx.HTTPError, KeyError, ValueError) as exc:
            errors.append(f"NVD stopped at {cve}: {exc}")
            break
    return out, errors
