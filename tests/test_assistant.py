from vulngraph import assistant

ROW = {"id": "SYNTHETIC-0001", "aliases": [], "application": "Demo", "component": "pkg:pypi/synthetic-parser@1.9.0",
       "relation": "transitive", "path": ["app", "web", "parser"], "status": "CONFIRMED_AFFECTED", "score": 47,
       "priority": "HIGH", "breakdown": {"cvss": 39.2, "kev": None},
       "sources": [{"references": ["https://example.test"], "fixed": ["1.10.0"]}]}

def ask(question, reply=None):
    return assistant.answer(question, [ROW], [], model=lambda q, f: reply)

def test_cited_answer():
    out = ask("Which transitive dependencies have critical vulnerabilities?")
    assert "SYNTHETIC-0001" in out["answer"] and out["citations"][0]["urls"]

def test_no_match_and_off_topic():
    assert ask("Which vulnerabilities are in CISA KEV?")["citations"] == []
    assert ask("What is the weather?")["citations"] == []

def test_llm_inventions_are_rejected():
    q = "What fixes synthetic-parser?"
    assert ask(q, "Upgrade to 1.10.0 [1]")["generated_by"] == "llm"
    for bad in ["Upgrade to 9.9.9 [1]", "CVE-2000-0001 applies [1]", "Upgrade to 1.10.0", "Fine [7]"]:
        assert ask(q, bad)["generated_by"] == "rules"
