"""Live public sources: OSV, CISA KEV, FIRST EPSS."""
import httpx
from . import sbom, sources

OSV = "https://api.osv.dev/v1"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS = "https://api.first.org/data/v1/epss"

def client() -> httpx.Client:
    return httpx.Client(timeout=30, transport=httpx.HTTPTransport(retries=3), follow_redirects=True)

def osv_advisories(http, purls: list[str]) -> list[dict]:
    ids, pending = set(), [{"package": {"purl": p}} for p in purls]
    while pending:
        batch, pending = pending[:1000], pending[1000:]
        r = http.post(f"{OSV}/querybatch", json={"queries": batch})
        r.raise_for_status()
        for query, result in zip(batch, r.json()["results"]):
            ids.update(v["id"] for v in result.get("vulns", []))
            if token := result.get("next_page_token"):
                pending.append({**query, "page_token": token})
    out = []
    for i in sorted(ids):
        r = http.get(f"{OSV}/vulns/{i}")
        r.raise_for_status()
        out.append(r.json())
    return out

def signals(http, cves: list[str]) -> tuple[set | None, dict, list[str]]:
    kev, epss, errors = None, {}, []
    try:
        r = http.get(KEV)
        r.raise_for_status()
        kev = {v["cveID"] for v in r.json()["vulnerabilities"]}
    except (httpx.HTTPError, KeyError, ValueError) as exc:
        errors.append(f"KEV unavailable: {exc}")
    try:
        for i in range(0, len(cves), 100):
            r = http.get(EPSS, params={"cve": ",".join(cves[i:i + 100])})
            r.raise_for_status()
            epss.update({d["cve"]: (float(d["epss"]), d["date"]) for d in r.json()["data"]})
    except (httpx.HTTPError, KeyError, ValueError) as exc:
        errors.append(f"EPSS unavailable: {exc}")
    return kev, epss, errors

def gather(bom: dict):
    purls = [c["purl"] for c in sbom.parse(bom)[0].values() if not sbom.problem(c.get("purl"))]
    with client() as http:
        advisories = osv_advisories(http, purls)
        extra = []
        try:
            advisories += sources.ghsa(http, purls)
        except (httpx.HTTPError, KeyError, ValueError) as exc:
            extra.append(f"GitHub unavailable: {exc}")
        cves = sorted({i for a in advisories for i in [a["id"], *a.get("aliases", [])] if i.startswith("CVE-")})
        kev, epss, errors = signals(http, cves)
        records, nvd_errors = sources.nvd(http, cves)
        return advisories, kev, epss, extra + errors + nvd_errors, records
