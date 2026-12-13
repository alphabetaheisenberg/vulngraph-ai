"""HTTP API. Every query is limited to the signed-in user's tenant."""
import hashlib
import json
import os
import uuid
from collections import Counter
from fastapi import Depends, FastAPI, Form, HTTPException, Query, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from . import assistant, auth, graph, sbom
from .auth import requires
from .db import Application, Component, DependencyEdge, Finding, Sbom, ScanJob, session

MAX_BYTES = int(os.getenv("MAX_UPLOAD_SIZE", 10_000_000))
MAX_COMPONENTS = int(os.getenv("MAX_COMPONENTS_PER_SBOM", 20_000))
app = FastAPI(title="VulnGraph AI")
app.include_router(auth.router)

def owned(s: Session, model, key: uuid.UUID, tenant_id: uuid.UUID):
    row = s.scalar(select(model).where(model.id == key, model.tenant_id == tenant_id))
    if not row:
        raise HTTPException(404, "Not found")
    return row

def save(s: Session, message: str):
    try:
        s.commit()
    except IntegrityError:
        s.rollback()
        raise HTTPException(409, message)

class NewApplication(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    criticality: float = Field(0.5, ge=0, le=1)

@app.post("/api/v1/applications", status_code=201)
def create_application(body: NewApplication, s: Session = Depends(session), t: uuid.UUID = Depends(requires("TENANT_ADMIN", "SECURITY_ANALYST"))):
    row = Application(tenant_id=t, **body.model_dump())
    s.add(row)
    save(s, "Application name already exists")
    return {"id": row.id, **body.model_dump()}

@app.get("/api/v1/applications")
def list_applications(s: Session = Depends(session), t: uuid.UUID = Depends(requires())):
    rows = s.scalars(select(Application).where(Application.tenant_id == t).order_by(Application.name))
    return [{"id": a.id, "name": a.name, "criticality": a.criticality} for a in rows]

@app.post("/api/v1/sboms/upload", status_code=201)
def upload(file: UploadFile, application_id: uuid.UUID = Form(),
           s: Session = Depends(session), t: uuid.UUID = Depends(requires("TENANT_ADMIN", "SECURITY_ANALYST", "DEVELOPER"))):
    owned(s, Application, application_id, t)
    data = file.file.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise HTTPException(413, "File too large")
    try:
        bom = json.loads(data)
        components, edges = sbom.parse(bom)
        routes = sbom.paths(bom, edges)
        if len(components) > MAX_COMPONENTS:
            raise ValueError("Too many components")
        if b"\\u0000" in data:
            raise ValueError("NUL characters are not allowed")
        rows, warnings = [], []
        for ref, c in components.items():
            path = routes.get(ref)
            relation = "unknown" if not path else "direct" if len(path) == 2 else "transitive"
            try:
                sbom.identity(c["purl"]) if c.get("purl") else warnings.append(f"{ref}: no PURL")
            except ValueError:
                warnings.append(f"{ref}: invalid PURL")
            rows.append(Component(bom_ref=ref, name=str(c["name"]), version=c.get("version"),
                                  purl=c.get("purl"), relation=relation, raw=c))
        pairs = sorted({(parent, child) for parent, children in edges.items() for child in children})
        known = set(components) | {bom.get("metadata", {}).get("component", {}).get("bom-ref")}
        warnings += [f"Unknown dependency ref: {r}" for r in sorted({r for p in pairs for r in p} - known)]
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        raise HTTPException(422, f"Invalid SBOM: {exc}")
    record = Sbom(id=uuid.uuid4(), tenant_id=t, application_id=application_id, filename=(file.filename or "")[:255],
                  spec_version=bom["specVersion"], sha256=hashlib.sha256(data).hexdigest(), warnings=warnings, document=bom)
    s.add(record)
    try:
        s.flush()
    except IntegrityError:
        raise HTTPException(409, "This SBOM is already uploaded for the application")
    for row in rows:
        row.sbom_id = record.id
    s.add_all(rows + [DependencyEdge(sbom_id=record.id, parent_ref=p, child_ref=c) for p, c in pairs])
    save(s, "SBOM could not be stored")
    return {"id": record.id, "components": len(rows), "warnings": warnings}

@app.get("/api/v1/sboms/{sbom_id}/components")
def list_components(sbom_id: uuid.UUID, limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0),
                    s: Session = Depends(session), t: uuid.UUID = Depends(requires())):
    owned(s, Sbom, sbom_id, t)
    rows = s.scalars(select(Component).where(Component.sbom_id == sbom_id)
                     .order_by(Component.bom_ref).limit(limit).offset(offset))
    return [{"ref": c.bom_ref, "name": c.name, "version": c.version, "purl": c.purl, "relation": c.relation}
            for c in rows]

@app.post("/api/v1/sboms/{sbom_id}/scan", status_code=202)
def request_scan(sbom_id: uuid.UUID, s: Session = Depends(session),
                 t: uuid.UUID = Depends(requires("TENANT_ADMIN", "SECURITY_ANALYST", "DEVELOPER"))):
    owned(s, Sbom, sbom_id, t)
    job = s.scalar(select(ScanJob).where(ScanJob.sbom_id == sbom_id, ScanJob.status.in_(["queued", "running"])))
    if not job:
        job = ScanJob(sbom_id=sbom_id)
        s.add(job)
        s.commit()
    return {"job_id": job.id, "status": job.status}

@app.get("/api/v1/sboms/{sbom_id}/findings")
def list_findings(sbom_id: uuid.UUID, s: Session = Depends(session), t: uuid.UUID = Depends(requires())):
    owned(s, Sbom, sbom_id, t)
    job = s.scalar(select(ScanJob).where(ScanJob.sbom_id == sbom_id).order_by(ScanJob.created_at.desc()).limit(1))
    rows = s.scalars(select(Finding).where(Finding.sbom_id == sbom_id).order_by(Finding.score.desc()))
    return {"last_scan": job and {"status": job.status, "error": job.error, "finished_at": job.finished_at,
                                  **(job.result or {})},
            "findings": [f.data for f in rows]}

def need_graph():
    if not graph.driver():
        raise HTTPException(503, "Graph database is not configured")

@app.get("/api/v1/graph/sbom/{sbom_id}")
def sbom_graph(sbom_id: uuid.UUID, s: Session = Depends(session), t: uuid.UUID = Depends(requires())):
    record = owned(s, Sbom, sbom_id, t)
    if graph.driver():
        rows = graph.query(graph.VIEW, tenant=str(t), sbom=str(sbom_id))
        return {"from": "Neo4j", **graph.as_graph(rows)}
    if not record.document:
        raise HTTPException(409, "Upload this SBOM again to see its graph")
    findings = [f.data for f in s.scalars(select(Finding).where(Finding.sbom_id == sbom_id))]
    data = graph.payload(record.document, *sbom.parse(record.document), findings)
    nodes = [{**c, "type": "component"} for c in data["components"]]
    nodes += [{"ref": v, "type": "vulnerability"} for v in sorted({f["id"] for f in findings})]
    known = {c["ref"] for c in data["components"]}
    edges = [{"source": p, "target": c, "type": "DEPENDS_ON"} for p, c in data["edges"] if p in known and c in known]
    edges += [{"source": c["ref"], "target": f["id"], "type": "COMPONENT_AFFECTED_BY"}
              for f in findings for c in data["components"] if c["purl"] == f["component"]]
    return {"from": "the database", "nodes": nodes, "edges": edges}

@app.get("/api/v1/graph/vulnerability/{vulnerability_id}", dependencies=[Depends(need_graph)])
def vulnerability_impact(vulnerability_id: str, t: uuid.UUID = Depends(requires())):
    return graph.query(graph.IMPACT, tenant=str(t), vuln=vulnerability_id)

class Question(BaseModel):
    question: str = Field(min_length=3, max_length=500)

def current_findings(s: Session, t: uuid.UUID):
    latest = {}  # newest SBOM of each of this tenant's applications
    for record, name in s.execute(select(Sbom, Application.name).join(Application, Application.id == Sbom.application_id)
                                  .where(Sbom.tenant_id == t).order_by(Sbom.uploaded_at)):
        latest[record.application_id] = (record, name)
    rows, gaps = [], []
    for record, name in latest.values():
        job = s.scalar(select(ScanJob).where(ScanJob.sbom_id == record.id, ScanJob.status == "succeeded")
                       .order_by(ScanJob.finished_at.desc()).limit(1))
        if not job:
            gaps.append(f"{name}: latest SBOM has no successful scan")
            continue
        gaps.append(f"{name}: scanned {job.finished_at:%Y-%m-%d}, {len(job.result['unchecked'])} unchecked component(s)")
        gaps += [f"{name}: {e}" for e in job.result["source_errors"]]
        rows += [{**f.data, "application": name}
                 for f in s.scalars(select(Finding).where(Finding.sbom_id == record.id))]
    return rows, gaps, len(latest)

@app.post("/api/v1/assistant/query")
def ask(body: Question, s: Session = Depends(session), t: uuid.UUID = Depends(requires())):
    rows, gaps, _ = current_findings(s, t)
    return assistant.answer(body.question, rows, gaps)

@app.get("/api/v1/sboms")
def list_sboms(application_id: uuid.UUID, s: Session = Depends(session), t: uuid.UUID = Depends(requires())):
    owned(s, Application, application_id, t)
    rows = s.scalars(select(Sbom).where(Sbom.application_id == application_id).order_by(Sbom.uploaded_at.desc()))
    return [{"id": r.id, "filename": r.filename, "uploaded_at": r.uploaded_at, "warnings": r.warnings} for r in rows]

@app.get("/api/v1/dashboard/summary")
def summary(s: Session = Depends(session), t: uuid.UUID = Depends(requires())):
    rows, gaps, applications = current_findings(s, t)
    priorities = Counter(r["priority"] for r in rows)
    return {"applications": applications, "findings": len(rows),
            "kev": sum((r["breakdown"]["kev"] or 0) > 0 for r in rows),
            "transitive": sum(r["relation"] == "transitive" for r in rows),
            "priorities": [{"name": p, "count": priorities[p]} for p in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")],
            "ecosystems": [{"name": n, "count": c} for n, c in
                           Counter(r["component"].split(":")[1].split("/")[0] for r in rows).most_common(8)],
            "notes": gaps}

@app.get("/health/live")
def live():
    return {"status": "ok"}

@app.get("/health/ready")
def ready(s: Session = Depends(session)):
    s.execute(text("select 1"))
    return {"status": "ready"}
