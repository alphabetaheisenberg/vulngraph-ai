"""Run queued scans: python -m vulngraph.worker"""
import logging
import time
from datetime import datetime, timedelta
from sqlalchemy import and_, delete, func, or_, select
from sqlalchemy.orm import Session
from . import graph, intel, sbom
from .cli import scan
from .db import Application, Finding, Sbom, ScanJob, engine

def run_once(fetch=intel.gather, only=None) -> bool:
    with Session(engine) as s:
        now = s.scalar(select(func.localtimestamp()))
        stale = and_(ScanJob.status == "running", ScanJob.started_at < now - timedelta(minutes=15))
        pick = ScanJob.id == only if only else or_(ScanJob.status == "queued", stale)
        job = s.scalar(select(ScanJob).where(pick)
                       .order_by(ScanJob.created_at).limit(1).with_for_update(skip_locked=True))
        if not job:
            return False
        job.status, job.started_at = "running", now
        s.commit()
        try:
            record = s.get(Sbom, job.sbom_id)
            if not record.document:
                raise ValueError("Uploaded before scanning existed; delete and upload again")
            app = s.get(Application, record.application_id)
            advisories, kev, epss, errors, *nvd = fetch(record.document)
            criticality = app.criticality
            out = scan(record.document, advisories, kev, epss, criticality, *nvd)
            # old findings are replaced only after a successful fetch and scan
            s.execute(delete(Finding).where(Finding.sbom_id == record.id))
            s.add_all(Finding(sbom_id=record.id, score=f["score"], priority=f["priority"], data=f)
                      for f in out["findings"])
            try:
                if graph.driver():
                    data = graph.payload(record.document, *sbom.parse(record.document), out["findings"])
                    graph.sync(str(record.tenant_id), str(app.id), app.name, str(record.id), data)
            except Exception as exc:  # findings are still saved if the graph is down
                errors = [*errors, f"Graph not updated: {exc}"]
            job.status, job.result = "succeeded", {"unchecked": out["unchecked"], "source_errors": errors}
        except Exception as exc:  # a bad job must not stop the worker
            logging.exception("Scan failed")
            s.rollback()
            job.status, job.error = "failed", f"{type(exc).__name__}: {exc}"[:500]
        job.finished_at = datetime.now()
        s.commit()
        return True

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    while True:
        if not run_once():
            time.sleep(3)
