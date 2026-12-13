# Architecture (as built)

## Flow
1. **Upload** (`POST /api/v1/sboms/upload`): the CycloneDX JSON is parsed (`sbom.py`), components and dependency edges are stored in PostgreSQL, and each component is marked direct, transitive or unknown from the shortest path from the root application.
2. **Scan request** (`POST /api/v1/sboms/{id}/scan`) adds a row to `scan_jobs`. The API never calls external sources itself.
3. **Worker** (`worker.py`) claims a job with `FOR UPDATE SKIP LOCKED`, fetches advisories (OSV, GitHub), KEV, EPSS and NVD (`intel.py`, `sources.py`), runs `cli.scan`, then replaces the SBOM's findings. Jobs left "running" for 15 minutes are claimed again. If fetching fails, the old findings stay.
4. **Graph**: if `NEO4J_URI` is set, the worker also writes the SBOM, components, `DEPENDS_ON` edges and affected-by edges to Neo4j (`graph.py`). Graph failure is recorded and does not fail the scan.
5. **Questions** (`assistant.py`): a rule-based planner filters the tenant's findings; `search.py` can reorder them; an optional LLM may reword the answer.

## Modules
| File | Job |
|---|---|
| `matching.py`, `maven.py`, `merge.py` | Version ranges, ecosystem ordering, alias grouping |
| `risk.py` | Score and priority |
| `sbom.py` | PURL identity, parsing, paths |
| `db.py`, `api.py`, `auth.py` | Tables, endpoints, login and roles |
| `graph.py` | Neo4j writes and fixed, parameterised queries |

## Tables
tenants, users, tenant_memberships, applications, sboms (original JSON kept), components, dependency_edges, scan_jobs, vulnerability_findings.
Not built from your spec: advisory and EPSS history tables, audit events, ingestion checkpoints. Findings keep their source evidence as JSON.

## Differences from the original specification
Search runs in memory, not in Neo4j indexes. Sources are queried per scan, not synced in bulk. No CPE matching, XML, schema validation or audit log. One role per user, and no super admin.
