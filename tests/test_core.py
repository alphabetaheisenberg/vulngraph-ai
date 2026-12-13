import json
from pathlib import Path
import pytest
from vulngraph import matching, risk
from vulngraph.cli import scan

FIX = Path(__file__).parents[1] / "fixtures"
EVENTS = [{"introduced": "1.0.0"}, {"fixed": "1.10.0"}]

@pytest.mark.parametrize("eco,version,expected", [
    ("PyPI", "1.9.0", True), ("PyPI", "1.10.0", False), ("PyPI", "1.0.0rc1", False),
    ("npm", "1.10.0-beta.1", True), ("npm", "0.9.0", False)])
def test_ranges(eco, version, expected):
    assert matching.in_range(eco, version, EVENTS) is expected

def test_unsupported_ecosystem_stays_unknown():
    adv = {"affected": [{"package": {"ecosystem": "nuget", "name": "a"},
                         "ranges": [{"type": "ECOSYSTEM", "events": EVENTS}]}]}
    assert matching.match("pkg:nuget/a@1.2", adv)[0] == "UNKNOWN"
    assert matching.match("pkg:npm/a@1.2.0", adv)[0] == "NOT_MAPPED"

def test_transitive_finding():
    load = lambda n: json.loads((FIX / n).read_text())
    result = scan(load("demo_sbom.json"), load("synthetic_advisories.json"))
    [f] = result["findings"]
    assert f["path"] == ["app", "web", "parser"] and f["relation"] == "transitive"
    assert f["priority"] == "HIGH" and f["missing"] == ["kev", "epss"]
    assert result["unchecked"][0]["component"] == "nov"

def test_missing_values():
    assert risk.score(None, None, None, 0.5, "unknown")["priority"] == "UNKNOWN"
    assert risk.score(5.0, True, None, 0.5, "direct")["priority"] == "HIGH"
