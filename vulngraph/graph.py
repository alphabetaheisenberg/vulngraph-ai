"""Neo4j dependency graph. Every query is parameterised and filtered by tenant."""
import os
from functools import lru_cache
from neo4j import GraphDatabase

SCHEMA = [
    "CREATE CONSTRAINT sbom_id IF NOT EXISTS FOR (s:SBOM) REQUIRE s.id IS UNIQUE",
    "CREATE CONSTRAINT app_id IF NOT EXISTS FOR (a:Application) REQUIRE a.id IS UNIQUE",
    "CREATE INDEX component_key IF NOT EXISTS FOR (c:Component) ON (c.tenant_id, c.sbom_id, c.ref)",
    "CREATE INDEX vuln_key IF NOT EXISTS FOR (v:Vulnerability) ON (v.tenant_id, v.id)",
]
WRITE = [
    "MATCH (c:Component {tenant_id:$tenant, sbom_id:$sbom}) DETACH DELETE c",
    """MERGE (a:Application {tenant_id:$tenant, id:$app}) SET a.name=$name
       MERGE (s:SBOM {tenant_id:$tenant, id:$sbom}) MERGE (a)-[:APPLICATION_HAS_SBOM]->(s)""",
    """MATCH (s:SBOM {tenant_id:$tenant, id:$sbom}) UNWIND $components AS row
       CREATE (s)-[:SBOM_CONTAINS]->(c:Component {tenant_id:$tenant, sbom_id:$sbom}) SET c += row""",
    """UNWIND $edges AS e
       MATCH (p:Component {tenant_id:$tenant, sbom_id:$sbom, ref:e[0]})
       MATCH (c:Component {tenant_id:$tenant, sbom_id:$sbom, ref:e[1]}) MERGE (p)-[:DEPENDS_ON]->(c)""",
    """UNWIND $findings AS f
       MATCH (c:Component {tenant_id:$tenant, sbom_id:$sbom, purl:f.component})
       MERGE (v:Vulnerability {tenant_id:$tenant, id:f.id}) SET v.aliases=f.aliases
       MERGE (c)-[r:COMPONENT_AFFECTED_BY]->(v) SET r.status=f.status, r.priority=f.priority""",
    "MATCH (v:Vulnerability {tenant_id:$tenant}) WHERE NOT (v)<--() DELETE v",
]
VIEW = """MATCH (c:Component {tenant_id:$tenant, sbom_id:$sbom})
OPTIONAL MATCH (c)-[r:DEPENDS_ON|COMPONENT_AFFECTED_BY]->(t {tenant_id:$tenant})
RETURN c{.ref, .name, .purl, .root} AS node, type(r) AS type, coalesce(t.ref, t.id) AS target,
       r.status AS status, r.priority AS priority"""
IMPACT = """MATCH (v:Vulnerability {tenant_id:$tenant}) WHERE v.id=$vuln OR $vuln IN v.aliases
MATCH (a:Application {tenant_id:$tenant})-[:APPLICATION_HAS_SBOM]->(s:SBOM)-[:SBOM_CONTAINS]->(c:Component)
      -[r:COMPONENT_AFFECTED_BY]->(v)
OPTIONAL MATCH (root:Component {tenant_id:$tenant, sbom_id:s.id, root:true})
OPTIONAL MATCH path = shortestPath((root)-[:DEPENDS_ON*..50]->(c))
RETURN a.name AS application, s.id AS sbom_id, c.purl AS component, r.status AS status,
       [n IN nodes(path) | n.name] AS path"""

@lru_cache
def driver():
    uri = os.getenv("NEO4J_URI")
    if not uri:
        return None
    d = GraphDatabase.driver(uri, auth=(os.getenv("NEO4J_USERNAME", "neo4j"), os.getenv("NEO4J_PASSWORD", "")))
    with d.session() as s:
        for statement in SCHEMA:
            s.run(statement).consume()
    return d

def payload(document: dict, components: dict, edges: dict, findings: list) -> dict:
    root = document.get("metadata", {}).get("component", {})
    rows = [{"ref": r, "name": c["name"], "purl": c.get("purl"), "root": False} for r, c in components.items()]
    if root.get("bom-ref") and root["bom-ref"] not in components:
        rows.append({"ref": root["bom-ref"], "name": root.get("name", "root"), "purl": None, "root": True})
    return {"components": rows, "findings": findings,
            "edges": [[p, c] for p, children in edges.items() for c in children]}

def sync(tenant: str, app: str, name: str, sbom_id: str, data: dict):
    def write(tx):
        for statement in WRITE:
            tx.run(statement, tenant=tenant, app=app, name=name, sbom=sbom_id, **data).consume()
    with driver().session() as s:
        s.execute_write(write)

def query(statement: str, **params) -> list[dict]:
    with driver().session() as s:
        return s.execute_read(lambda tx: tx.run(statement, **params).data())

def as_graph(rows: list[dict]) -> dict:
    nodes, edges = {}, []
    for r in rows:
        nodes[r["node"]["ref"]] = {**r["node"], "type": "component"}
        if r["type"] == "COMPONENT_AFFECTED_BY":
            nodes[r["target"]] = {"ref": r["target"], "type": "vulnerability"}
        if r["type"]:
            edges.append({"source": r["node"]["ref"], "target": r["target"], "type": r["type"],
                          "status": r["status"], "priority": r["priority"]})
    return {"nodes": list(nodes.values()), "edges": edges}
