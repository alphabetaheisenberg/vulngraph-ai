import httpx
import pytest
from vulngraph import matching, sources

def advisory(text):
    return sources.to_osv({"ghsa_id": "GHSA-SYNTHETIC", "html_url": "https://example.test", "cve_id": None,
        "vulnerabilities": [{"package": {"ecosystem": "pip", "name": "demo"}, "vulnerable_version_range": text}]})

@pytest.mark.parametrize("text,version,expected", [
    (">= 1.0, < 2.0", "1.5", "CONFIRMED_AFFECTED"), (">= 1.0, < 2.0", "2.0", "CONFIRMED_NOT_AFFECTED"),
    ("<= 2.0", "2.0", "CONFIRMED_AFFECTED"), ("= 1.2", "1.3", "CONFIRMED_NOT_AFFECTED"),
    ("> 1.0", "1.5", "UNKNOWN")])
def test_github_ranges(text, version, expected):
    assert matching.match(f"pkg:pypi/demo@{version}", advisory(text))[0] == expected

def test_nvd_parsing_and_failure():
    def handler(request):
        if request.url.params["cveId"] == "CVE-0000-0002":
            return httpx.Response(503)
        return httpx.Response(200, json={"vulnerabilities": [{"cve": {"metrics": {"cvssMetricV31": [
            {"type": "Primary", "cvssData": {"baseScore": 5.0, "vectorString": "synthetic"}}]}}}]})
    http = httpx.Client(transport=httpx.MockTransport(handler))
    out, errors = sources.nvd(http, ["CVE-0000-0001", "CVE-0000-0002"], pause=lambda _: None)
    assert out["CVE-0000-0001"]["cvss"] == 5.0 and "CVE-0000-0002" in errors[0]
