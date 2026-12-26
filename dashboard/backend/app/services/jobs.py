"""Retry, cancel and start analysis jobs. Every change is one conditional UPDATE, so it can't clash with the runner."""
from __future__ import annotations

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from ..errors import ApiError, not_found
from ..events import EventBus
from ..models import AnalysisJob, Capture, utcnow
from .captures import ACTIVE_STATES, job_json

RETRYABLE = ("failed", "cancelled", "done")   # done = analyse again; the new results replace the old ones


def _job(db: Session, job_id: int) -> AnalysisJob:
    job = db.get(AnalysisJob, job_id, populate_existing=True)
    if job is None:
        raise not_found(f"Job {job_id}")
    return job


def _publish(db: Session, bus: EventBus | None, job_id: int) -> AnalysisJob:
    job = _job(db, job_id)
    if bus:
        bus.publish("job", job_json(job, job.capture.file_name), db)
    return job


def retry(db: Session, bus: EventBus | None, job_id: int) -> AnalysisJob:
    _job(db, job_id)
    changed = db.execute(update(AnalysisJob)
                         .where(AnalysisJob.id == job_id, AnalysisJob.state.in_(RETRYABLE))
                         .values(state="queued", progress=0, attempt=AnalysisJob.attempt + 1, error=None,
                                 started_at=None, finished_at=None, cancel_requested=False)).rowcount
    db.commit()
    if not changed:
        state = _job(db, job_id).state
        raise ApiError(409, "job_busy", f"Job {job_id} is {state}; only a failed, cancelled or finished job can be "
                       "run again.", {"state": state})
    return _publish(db, bus, job_id)


def cancel(db: Session, bus: EventBus | None, job_id: int) -> AnalysisJob:
    _job(db, job_id)
    # Not started yet: cancelled at once.
    if db.execute(update(AnalysisJob).where(AnalysisJob.id == job_id, AnalysisJob.state == "queued")
                  .values(state="cancelled", finished_at=utcnow())).rowcount:
        db.commit()
        return _publish(db, bus, job_id)
    # Running: ask the runner; it stops at its next check, removes partial results, and marks it cancelled.
    if db.execute(update(AnalysisJob).where(AnalysisJob.id == job_id, AnalysisJob.state.in_(ACTIVE_STATES))
                  .values(cancel_requested=True)).rowcount:
        db.commit()
        return _publish(db, bus, job_id)
    db.commit()
    state = _job(db, job_id).state
    raise ApiError(409, "job_finished", f"Job {job_id} is already {state}; there is nothing to cancel.",
                   {"state": state})


def start_analysis(db: Session, bus: EventBus | None, capture: Capture) -> AnalysisJob:
    """For captures uploaded while auto_analyze was off. One job per capture: after that, use retry."""
    existing = db.scalar(select(AnalysisJob).where(AnalysisJob.capture_id == capture.id).order_by(AnalysisJob.id.desc()))
    if existing is not None:
        raise ApiError(409, "job_exists", f"Capture {capture.id} already has job {existing.id} ({existing.state}). "
                       "Use retry on that job to analyse it again.", {"job_id": existing.id, "state": existing.state})
    job = AnalysisJob(capture_id=capture.id, state="queued", progress=0)
    db.add(job)
    db.commit()
    return _publish(db, bus, job.id)
