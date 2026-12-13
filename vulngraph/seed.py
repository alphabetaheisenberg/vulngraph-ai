"""Local demo data. All vulnerability records here are made up (IDs start with SYNTHETIC)."""
import json
import os
import sys
from datetime import datetime
from pathlib import Path
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session
from . import users, worker
from .api import app
from .db import ScanJob, Sbom, User, engine

FIXTURES = Path(__file__).parents[1] / "fixtures"
PASSWORD = "demo-password-123"
ACCOUNTS = {"admin": "TENANT_ADMIN", "analyst": "SECURITY_ANALYST", "developer": "DEVELOPER", "viewer": "VIEWER"}

def main():
    if os.getenv("ENVIRONMENT") == "production":
        sys.exit("Refusing to create demo accounts in production")
    with Session(engine) as s:
        for name, role in ACCOUNTS.items():
            email = f"{name}@demo.local"
            if not s.scalar(select(User).where(User.email == email)):
                users.create(email, "Demo Org", role, PASSWORD)
    client = TestClient(app)
    token = client.post("/api/v1/auth/login", data={"username": "admin@demo.local", "password": PASSWORD})
    client.headers["Authorization"] = f"Bearer {token.json()['access_token']}"
    name = "Demo E-Commerce Platform"
    made = client.post("/api/v1/applications", json={"name": name, "criticality": 0.8})
    app_id = made.json()["id"] if made.status_code == 201 else next(
        a["id"] for a in client.get("/api/v1/applications").json() if a["name"] == name)
    client.post("/api/v1/sboms/upload", data={"application_id": app_id},
                files={"file": ("demo_sbom.json", (FIXTURES / "demo_sbom.json").read_bytes())})
    with Session(engine) as s:
        record = s.scalar(select(Sbom).where(Sbom.application_id == app_id).order_by(Sbom.uploaded_at.desc()))
        # created as "running" so the background worker does not pick it up and query live sources
        job = ScanJob(sbom_id=record.id, status="running", started_at=datetime.now())
        s.add(job)
        s.commit()
        advisories = json.loads((FIXTURES / "synthetic_advisories.json").read_text())
        worker.run_once(lambda bom: (advisories, None, {}, ["Demo data: KEV, EPSS and NVD not used"]), only=job.id)
    print(f"Demo ready. Sign in as admin@demo.local with password {PASSWORD} (local use only).")

if __name__ == "__main__":
    main()
