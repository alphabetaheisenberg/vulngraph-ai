import pytest
from vulngraph.cli import scan
from vulngraph.maven import MavenVersion as V

@pytest.mark.parametrize("low,high", [
    ("1.9", "1.10"), ("1.0-alpha1", "1.0-beta1"), ("1.0-rc1", "1.0"), ("1.0-SNAPSHOT", "1.0"),
    ("1.0", "1.0-sp1"), ("1.0", "1.0.1"), ("1.0-sp1", "1.0.1"), ("2.0-beta9", "2.0")])
def test_maven_order(low, high):
    assert V(low) < V(high) and V(high) > V(low)

@pytest.mark.parametrize("a,b", [("1", "1.0.0"), ("1.0-ga", "1.0"), ("1.0-cr1", "1.0-rc1"), ("1.0a1", "1.0-alpha-1")])
def test_maven_equal(a, b):
    assert V(a) == V(b)

def advisory(i, fixed, aliases=(), **extra):
    return {"id": i, "aliases": list(aliases), **extra, "affected": [{
        "package": {"ecosystem": "Maven", "name": "g:a"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]}

BOM = {"bomFormat": "CycloneDX", "specVersion": "1.6",
       "components": [{"bom-ref": "a", "name": "a", "purl": "pkg:maven/g/a@1.5"}]}

def test_aliases_merge_transitively():
    [f] = scan(BOM, [advisory("SYN-A", "2.0", ["SYN-X"]), advisory("SYN-B", "2.0", ["SYN-Y"]),
                     advisory("SYN-C", "2.0", ["SYN-X", "SYN-Y"])])["findings"]
    assert len(f["sources"]) == 3 and f["status"] == "CONFIRMED_AFFECTED"

def test_conflict_is_not_confirmed():
    [f] = scan(BOM, [advisory("SYN-A", "2.0"), advisory("SYN-B", "1.2", ["SYN-A"])])["findings"]
    assert f["status"] == "POTENTIALLY_AFFECTED"

def test_withdrawn_is_ignored():
    assert scan(BOM, [advisory("SYN-A", "2.0", withdrawn="2026-01-01T00:00:00Z")])["findings"] == []
