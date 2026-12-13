import json
import os
from pathlib import Path
from uuid import uuid4
import pytest
from vulngraph import graph, sbom

BOM = json.loads((Path(__file__).parents[1] / "fixtures/demo_sbom.json").read_text())
FINDING = {"component": "pkg:pypi/synthetic-parser@1.9.0", "id": "SYNTHETIC-0001", "aliases": [],
           "status": "CONFIRMED_AFFECTED", "priority": "HIGH"}

def test_payload_has_root():
    data = graph.payload(BOM, *sbom.parse(BOM), [FINDING])
    assert [c["ref"] for c in data["components"] if c["root"]] == ["app"] and ["web", "parser"] in data["edges"]

@pytest.mark.skipif(not os.getenv("NEO4J_URI"), reason="needs Neo4j")
def test_transitive_path_and_tenant_isolation():
    tenant, app, bom_id = str(uuid4()), str(uuid4()), str(uuid4())
    graph.sync(tenant, app, "Demo", bom_id, graph.payload(BOM, *sbom.parse(BOM), [FINDING]))
    [hit] = graph.query(graph.IMPACT, tenant=tenant, vuln="SYNTHETIC-0001")
    assert hit["path"] == ["Demo E-Commerce Platform", "synthetic-web", "synthetic-parser"]
    assert graph.query(graph.IMPACT, tenant=str(uuid4()), vuln="SYNTHETIC-0001") == []
    assert len(graph.as_graph(graph.query(graph.VIEW, tenant=tenant, sbom=bom_id))["nodes"]) == 5
    graph.sync(tenant, app, "Demo", bom_id, graph.payload(BOM, *sbom.parse(BOM), []))
    assert graph.query(graph.IMPACT, tenant=tenant, vuln="SYNTHETIC-0001") == []
