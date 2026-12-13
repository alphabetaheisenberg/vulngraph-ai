from vulngraph import search

def row(i, text):
    return {"id": i, "aliases": [], "component": "pkg:pypi/demo@1.0", "sources": [{"text": text}]}

ROWS = [row("SYNTHETIC-1", "denial of service"), row("SYNTHETIC-2", "remote code execution"),
        row("SYNTHETIC-3", "attacker runs commands")]

def test_keyword_ranking_keeps_every_row():
    out, method = search.rank("remote code execution", ROWS, embed=None)
    assert out[0]["id"] == "SYNTHETIC-2" and len(out) == 3

def test_semantic_list_is_fused():
    fake = lambda text: (1.0,) if "commands" in text or text == "remote code execution" else (0.0,)
    out, method = search.rank("remote code execution", ROWS, embed=fake)
    assert {r["id"] for r in out[:2]} == {"SYNTHETIC-2", "SYNTHETIC-3"} and method == "keyword and semantic"

def test_rrf_rewards_agreement():
    assert search.rrf([1, 2, 3], [2, 3, 1])[0] == 2
