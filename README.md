# VulnGraph AI

Checks a CycloneDX SBOM against public vulnerability data (OSV, GitHub advisories, NVD, CISA KEV, FIRST EPSS),
traces dependency paths, ranks findings with a documented score, and answers questions with cited evidence.

## Status
| Area | State |
|---|---|
| Version matching (PyPI, npm, Go, Cargo, Maven), alias merging, risk score, SBOM parsing | Implemented and unit tested |
| Login, roles, tenant isolation, upload, scan jobs (PostgreSQL) | Implemented and tested against PostgreSQL, locally and in GitHub Actions |
| Website (overview, scans, graph, assistant) | Tried in a browser with the demo data. Other roles and uploading your own SBOM through the page are untested |
| Neo4j graph | Tested in GitHub Actions and shown working in the browser |
| Docker setup | Started successfully with `docker compose up --build` on Windows; images build in CI |
| Live OSV, KEV, EPSS, NVD, GitHub calls | Implemented; only simulated in tests, not yet checked against the live services |
| Semantic search model, LLM wording | Optional; not run |
| Not built | XML SBOMs, schema validation, CPE matching, scheduled bulk sync, audit log, settings and user screens, charts over time, benchmarks |

Documentation: [architecture](docs/architecture.md), [interview preparation](docs/interview-preparation.md).

## Run with Docker
    cp .env.example .env        # then put a random value after SECRET_KEY=
    docker compose up --build
    docker compose exec api python -m vulngraph.users you@example.com MyOrg TENANT_ADMIN

Open http://localhost:3000 (API docs at http://localhost:8000/docs, Neo4j at http://localhost:7474).
Generate a secret with `python -c "import secrets;print(secrets.token_hex(32))"`.

## Run without Docker for the app
    docker compose -f compose.yaml -f compose.dev.yaml up -d postgres neo4j
    pip install -r requirements.txt
    export DATABASE_URL=postgresql+psycopg://vulngraph:localdev@127.0.0.1:5432/vulngraph SECRET_KEY=...
    export NEO4J_URI=bolt://127.0.0.1:7687 NEO4J_PASSWORD=localdevpassword
    alembic upgrade head
    uvicorn vulngraph.api:app          # second terminal: python -m vulngraph.worker
    cd frontend && npm install && npm run dev

In PowerShell use `$env:NAME = "value"` instead of `export`.

## Demo data (local only)
    python -m vulngraph.seed      # Docker: docker compose exec api python -m vulngraph.seed

Creates demo users (admin@demo.local, analyst@demo.local, developer@demo.local, viewer@demo.local, all with password `demo-password-123`) and the application "Demo E-Commerce Platform" with made-up findings (IDs start with SYNTHETIC). Refuses to run when `ENVIRONMENT=production`.

## Tests
    python -m pytest -q                # database tests need DATABASE_URL, graph test needs NEO4J_URI
    cd frontend && npm test

## Command-line scan
    python -m vulngraph.cli fixtures/demo_sbom.json --advisories fixtures/synthetic_advisories.json   # offline, made-up data
    python -m vulngraph.cli your-sbom.json                                                            # live sources

## How it works
- **Matching** is rule based, never by an LLM. Versions use each ecosystem's own ordering. Doubtful cases stay UNKNOWN or POTENTIALLY_AFFECTED; packages from unsupported ecosystems are listed as unchecked.
- **Score** (0 to 100): CVSS 40, KEV 25, EPSS 20, application criticality 10, direct/transitive 5. Missing signals are listed and shown as a score range, not counted as zero. A CVSS of 9 or more is at least HIGH; KEV is at least HIGH. Weights are in `vulngraph/risk.py`.
- **Assistant**: a rule-based planner filters stored findings; an optional LLM (`LLM_BASE_URL`, `LLM_MODEL`, `LLM_API_KEY`, e.g. Ollama at `http://localhost:11434/v1`) may reword the cited evidence, and is ignored if it adds IDs or versions that are not in that evidence. Ranking by text uses keyword scoring, plus embeddings if `requirements-embeddings.txt` is installed, merged with reciprocal rank fusion, in memory rather than in Neo4j indexes.
- **Optional keys**: `GITHUB_TOKEN`, `NVD_API_KEY` raise rate limits.

## Known limits
Findings come from the latest SBOM per application and from the sources reachable at scan time. KEV or EPSS being unavailable shows as unknown. Not a replacement for a security review.
