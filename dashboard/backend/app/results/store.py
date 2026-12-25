"""Storing checked results (the "store" and "generate alerts" steps of the flow), in one transaction.

    store_results(db, job, results)   used by the job runner once the AI pipeline is connected,
                                      and today by `python -m app import-results`.

Re-running a job replaces its earlier run (decision 7): the old run's flows go and the new ones come in the same
transaction, so an alert that gets flows again keeps its id, status, assignee and notes. Alerts left with no
flows are deleted. A closed alert reopens when new activity arrives for it (decision 16): more flows than before,
or flows later than its last seen time.
"""
from __future__ import annotations

import logging
import time
from dataclasses import asdict, dataclass

from sqlalchemy import delete, func, insert, select
from sqlalchemy.orm import Session

from ..errors import ApiError, not_found
from ..events import record
from ..models import Alert, AlertFlow, AnalysisJob, Capture, Flow, PipelineRun, utcnow
from ..services.alerts import add_event, alert_key, new_alert_id, refresh_alerts
from .reader import Results, ResultsError

log = logging.getLogger(__name__)
BATCH = 5000


@dataclass
class StoreSummary:
    run_id: int
    job_id: int
    capture_id: int
    flows: int
    benign: int
    malicious: int
    labels: dict[str, int]
    alerts_new: int
    alerts_updated: int
    alerts_reopened: int
    alerts_deleted: int
    replaced_runs: int
    warnings: list[str]

    def as_dict(self) -> dict:
        return asdict(self)


def check_labels(results: Results, known: set[str]) -> None:
    """With NG_KNOWN_LABELS set, every label must be on the list (compared exactly; BENIGN in any case)."""
    if not known:
        return
    unknown = sorted({f.label for f in results.flows if f.label not in known and not f.benign})
    if unknown:
        raise ResultsError(f"Labels not in NG_KNOWN_LABELS: {', '.join(unknown[:20])}. Nothing was stored.",
                           [f"known labels: {', '.join(sorted(known))}"])


def store_results(db: Session, job: AnalysisJob, results: Results, started_at=None, bus=None) -> StoreSummary:
    t0 = time.monotonic()
    # Alerts this result will feed, as they are now (to tell new activity from a replacement of the same data).
    keys = {alert_key(f.label, f.src_ip, f.dst_ip) for f in results.flows if not f.benign}
    before = {a.key: (a.flow_count, a.last_seen) for a in db.scalars(select(Alert).where(Alert.key.in_(keys)))} if keys else {}

    # 1. The job's earlier run goes (cascade: flows, alert links). Alerts are recounted at the end.
    old_runs = db.scalars(select(PipelineRun.id).where(PipelineRun.job_id == job.id)).all()
    old_alert_ids = set(db.scalars(select(AlertFlow.alert_id).distinct()
                                   .join(Flow, Flow.id == AlertFlow.flow_id)
                                   .where(Flow.run_id.in_(old_runs))).all()) if old_runs else set()
    if old_runs:
        db.execute(delete(PipelineRun).where(PipelineRun.id.in_(old_runs)))

    # 2. The run and its flows.
    run = PipelineRun(job_id=job.id, started_at=started_at or utcnow(), **results.meta)
    db.add(run)
    db.flush()
    # Ids are given here rather than read back with RETURNING (which makes SQLite insert row by row).
    # Safe: this transaction already holds SQLite's only write lock (the run was just inserted).
    first_id = (db.scalar(select(func.max(Flow.id))) or 0) + 1
    flow_ids = list(range(first_id, first_id + len(results.flows)))
    rows = [{"id": flow_id, "run_id": run.id, "flow_key": f.flow_key, "ts": f.ts, "src_ip": f.src_ip, "src_port": f.src_port,
             "dst_ip": f.dst_ip, "dst_port": f.dst_port, "protocol": f.protocol, "duration": f.duration,
             "packets": f.packets, "bytes": f.bytes, "label": f.label,
             "status": "benign" if f.benign else "malicious", "confidence": f.confidence,
             "conversation_key": f.conversation_key} for flow_id, f in zip(flow_ids, results.flows)]
    for i in range(0, len(rows), BATCH):
        db.execute(insert(Flow.__table__), rows[i:i + BATCH])

    # 3. Alerts: one per label + source + destination, created when new.
    alerts: dict[str, Alert] = {}
    links = []
    new_count = 0
    for flow, flow_id in zip(results.flows, flow_ids):
        if flow.benign:
            continue
        key = alert_key(flow.label, flow.src_ip, flow.dst_ip)
        alert = alerts.get(key)
        if alert is None:
            alert = db.scalar(select(Alert).where(Alert.key == key))
            if alert is None:
                alert = Alert(id=new_alert_id(db, key), key=key, label=flow.label, src_ip=flow.src_ip,
                              dst_ip=flow.dst_ip, ports="[]", flow_count=0, status="open", created_at=utcnow(),
                              updated_at=utcnow())
                db.add(alert)
                db.flush()
                new_count += 1
            alerts[key] = alert
        links.append({"alert_id": alert.id, "flow_id": flow_id})
    for i in range(0, len(links), BATCH):
        db.execute(insert(AlertFlow.__table__), links[i:i + BATCH])

    touched = {a.id for a in alerts.values()}
    counts = refresh_alerts(db, touched | old_alert_ids)

    # 4. Closed alerts with new activity open again, with a line in their timeline.
    reopened = 0
    for alert in alerts.values():
        if alert.key not in before or alert.status != "closed":
            continue
        old_count, old_last = before[alert.key]
        newer = alert.last_seen is not None and (old_last is None or alert.last_seen > old_last)
        if alert.flow_count > old_count or newer:
            add_event(db, alert, "status", "closed", "open",
                      f"Reopened: new activity from capture run {run.id} "
                      f"({alert.flow_count} flows now, {old_count} before).", None)
            alert.status = "open"
            reopened += 1

    run.finished_at = utcnow()
    run.duration_s = round(time.monotonic() - t0, 3)
    db.flush()
    labels: dict[str, int] = {}
    for f in results.flows:
        labels[f.label] = labels.get(f.label, 0) + 1
    malicious = sum(1 for f in results.flows if not f.benign)
    summary = StoreSummary(run_id=run.id, job_id=job.id, capture_id=job.capture_id, flows=len(results.flows),
                           benign=len(results.flows) - malicious, malicious=malicious, labels=labels,
                           alerts_new=new_count, alerts_updated=len(alerts) - new_count, alerts_reopened=reopened,
                           alerts_deleted=counts["deleted"], replaced_runs=len(old_runs), warnings=results.warnings)
    alert_ids = sorted(a.id for a in alerts.values())
    record(db, "results", {**summary.as_dict(), "alert_ids": alert_ids[:1000], "alert_count": len(alert_ids)}, bus)
    log.info("Stored run %s for job %s: %s flows (%s malicious), %s new alerts, %s updated, %s reopened, %s deleted",
             run.id, job.id, summary.flows, malicious, new_count, summary.alerts_updated, reopened, counts["deleted"])
    return summary


def job_for_import(db: Session, capture_id: int) -> AnalysisJob:
    """The capture's latest job, which must be done (indexed) before results are added to it."""
    capture = db.get(Capture, capture_id)
    if capture is None:
        raise not_found(f"Capture {capture_id}")
    job = db.scalar(select(AnalysisJob).where(AnalysisJob.capture_id == capture_id).order_by(AnalysisJob.id.desc()))
    if job is None or job.state != "done":
        state = "has no job" if job is None else f"job {job.id} is {job.state}"
        raise ApiError(409, "job_not_done",
                       f"Results can only be added to a capture whose latest job is done; capture {capture_id} {state}.",
                       {"job_id": job.id if job else None, "job_state": job.state if job else None})
    return job
