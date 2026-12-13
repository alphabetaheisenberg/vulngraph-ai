import json
import os
from pathlib import Path
from uuid import uuid4
import pytest

if not os.getenv("DATABASE_URL"):
    pytest.skip("set DATABASE_URL to run database tests", allow_module_level=True)

os.environ.setdefault("SECRET_KEY", "test-only-" + "x" * 32)

from fastapi.testclient import TestClient
from vulngraph.api import app
from vulngraph.users import create

client = TestClient(app)

def sign_in(role="TENANT_ADMIN"):
    email = f"{uuid4()}@example.test"
    create(email, str(uuid4()), role, "test-password-123")
    r = client.post("/api/v1/auth/login", data={"username": email, "password": "test-password-123"})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}

@pytest.fixture(autouse=True)
def signed_in():
    client.headers.update(sign_in())
DEMO = (Path(__file__).parents[1] / "fixtures/demo_sbom.json").read_bytes()

def upload(app_id, data):
    return client.post("/api/v1/sboms/upload", data={"application_id": app_id}, files={"file": ("a.json", data)})

def new_app():
    return client.post("/api/v1/applications", json={"name": str(uuid4())}).json()["id"]

def test_upload_and_read_back():
    app_id = new_app()
    first = upload(app_id, DEMO)
    assert first.status_code == 201 and first.json()["components"] == 3
    rows = client.get(f"/api/v1/sboms/{first.json()['id']}/components").json()
    assert {r["ref"]: r["relation"] for r in rows} == {"web": "direct", "parser": "transitive", "nov": "unknown"}
    assert upload(app_id, DEMO).status_code == 409

@pytest.mark.parametrize("data", [b"nope", b"[]", b'{"bomFormat":"CycloneDX","specVersion":"9"}'])
def test_rejects_bad_files(data):
    assert upload(new_app(), data).status_code == 422

def test_unknown_application():
    assert upload(str(uuid4()), DEMO).status_code == 404

def test_other_tenant_sees_nothing():
    app_id = new_app()
    sbom_id = upload(app_id, DEMO).json()["id"]
    client.headers.update(sign_in())
    assert client.get(f"/api/v1/sboms/{sbom_id}/components").status_code == 404
    assert upload(app_id, DEMO).status_code == 404
    assert client.get("/api/v1/applications").json() == []

def test_viewer_cannot_write():
    client.headers.update(sign_in("VIEWER"))
    assert client.post("/api/v1/applications", json={"name": "x"}).status_code == 403

@pytest.mark.parametrize("header", ["", "Bearer forged"])
def test_requires_valid_token(header):
    client.headers["Authorization"] = header
    assert client.get("/api/v1/applications").status_code == 401

def test_repeated_wrong_passwords_are_blocked():
    body = {"username": f"{uuid4()}@example.test", "password": "wrong"}
    codes = [client.post("/api/v1/auth/login", data=body).status_code for _ in range(6)]
    assert codes == [401] * 5 + [429]

def test_scan_findings_survive_a_failed_rescan():
    from vulngraph.worker import run_once
    fixtures = Path(__file__).parents[1] / "fixtures"
    advisories = json.loads((fixtures / "synthetic_advisories.json").read_text())
    sbom_id = upload(new_app(), DEMO).json()["id"]
    url = f"/api/v1/sboms/{sbom_id}"
    assert client.post(f"{url}/scan").status_code == 202
    assert run_once(lambda bom: (advisories, None, {}, []))
    done = client.get(f"{url}/findings").json()
    assert done["last_scan"]["status"] == "succeeded" and done["findings"][0]["priority"] == "HIGH"

    def offline(bom):
        raise ConnectionError("source down")

    client.post(f"{url}/scan")
    run_once(offline)
    after = client.get(f"{url}/findings").json()
    assert after["last_scan"]["status"] == "failed" and after["findings"] == done["findings"]
    client.headers.update(sign_in())
    assert client.get(f"{url}/findings").status_code == 404
    assert client.post(f"{url}/scan").status_code == 404

def test_unsupported_ecosystem_is_not_reported_clean():
    from vulngraph.sbom import problem
    assert problem("pkg:nuget/a@1.0") == "unsupported ecosystem"

def test_assistant_endpoint_is_tenant_scoped():
    upload(new_app(), DEMO)
    ask = lambda: client.post("/api/v1/assistant/query", json={"question": "any vulnerabilities?"}).json()
    assert "no successful scan" in ask()["limitations"][0]
    client.headers.update(sign_in())
    assert ask()["limitations"] == []

def test_summary_and_graph_without_neo4j(monkeypatch):
    monkeypatch.setattr("vulngraph.graph.driver", lambda: None)
    sbom_id = upload(new_app(), DEMO).json()["id"]
    assert client.get("/api/v1/dashboard/summary").json()["applications"] == 1
    out = client.get(f"/api/v1/graph/sbom/{sbom_id}").json()
    assert {"source": "web", "target": "parser", "type": "DEPENDS_ON"} in out["edges"]

def test_health():
    assert client.get("/health/live").status_code == 200 and client.get("/health/ready").status_code == 200

def test_seed_is_repeatable():
    from vulngraph.seed import PASSWORD, main
    main()
    main()
    r = client.post("/api/v1/auth/login", data={"username": "analyst@demo.local", "password": PASSWORD})
    client.headers["Authorization"] = f"Bearer {r.json()['access_token']}"
    app_id = next(a["id"] for a in client.get("/api/v1/applications").json() if a["name"].startswith("Demo"))
    [bom] = client.get(f"/api/v1/sboms?application_id={app_id}").json()
    found = client.get(f"/api/v1/sboms/{bom['id']}/findings").json()["findings"]
    assert [f["priority"] for f in found] == ["HIGH"] and found[0]["relation"] == "transitive"
