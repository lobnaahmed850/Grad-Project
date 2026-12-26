"""Jobs: the analysis of each capture.

    GET  /api/jobs                ?state=queued,failed&capture_id=&sort=&limit=&offset=     Tier 1+
    GET  /api/jobs/{id}           with its capture and the end of its log                  Tier 1+
    POST /api/jobs/{id}/retry     failed / cancelled / done -> queued (attempt + 1)         Tier 2+
    POST /api/jobs/{id}/cancel    queued -> cancelled; running -> cancelled at next check   Tier 2+
"""
from __future__ import annotations

from collections import deque
from pathlib import Path

from fastapi import APIRouter, Depends, Query, Request
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..deps import get_db, require
from ..errors import ApiError, not_found
from ..models import JOB_STATES, AnalysisJob, Capture
from ..permissions import Permission
from ..services import jobs as svc
from ..services.accounts import Signed
from ..services.captures import capture_json, job_json
from .common import Page, order_by, page_json, page_params, paginate

router = APIRouter(prefix="/api/jobs", tags=["jobs"])

SORTS = {"id": AnalysisJob.id, "created_at": AnalysisJob.created_at, "started_at": AnalysisJob.started_at,
         "finished_at": AnalysisJob.finished_at, "state": AnalysisJob.state}
LOG_TAIL_LINES = 50


def wake_runner(request: Request) -> None:
    runner = getattr(request.app.state, "runner", None)
    if runner is not None:
        runner.wake()


def _states(value: str | None) -> list[str] | None:
    if not value:
        return None
    states = [s.strip() for s in value.split(",") if s.strip()]
    unknown = [s for s in states if s not in JOB_STATES]
    if unknown:
        raise ApiError(422, "validation_error", f"Unknown job state '{unknown[0]}'.",
                       [{"field": "state", "problem": f"use one of: {', '.join(JOB_STATES)}"}])
    return states


@router.get("")
def list_jobs(state: str | None = Query(None, description="one or more states, comma-separated"),
              capture_id: int | None = Query(None, ge=1),
              sort: str | None = Query(None, description="id, created_at, started_at, finished_at, state; - = descending"),
              page: Page = Depends(page_params), db: Session = Depends(get_db),
              _me: Signed = Depends(require(Permission.VIEW))):
    query = select(AnalysisJob).order_by(order_by(sort, SORTS, "-id"), AnalysisJob.id.desc())
    if states := _states(state):
        query = query.where(AnalysisJob.state.in_(states))
    if capture_id is not None:
        query = query.where(AnalysisJob.capture_id == capture_id)
    items, total = paginate(db, query, page)
    names = dict(db.execute(select(Capture.id, Capture.file_name)
                            .where(Capture.id.in_({j.capture_id for j in items}))).all()) if items else {}
    return page_json([job_json(j, names.get(j.capture_id)) for j in items], total, page)


def _log_tail(job: AnalysisJob) -> list[str]:
    if not job.log_path or not Path(job.log_path).is_file():
        return []
    with open(job.log_path, encoding="utf-8", errors="replace") as handle:
        return [line.rstrip("\n") for line in deque(handle, maxlen=LOG_TAIL_LINES)]


@router.get("/{job_id}")
def get_job(job_id: int, db: Session = Depends(get_db), _me: Signed = Depends(require(Permission.VIEW))):
    job = db.get(AnalysisJob, job_id)
    if job is None:
        raise not_found(f"Job {job_id}")
    capture = db.get(Capture, job.capture_id)
    return {**job_json(job, capture.file_name), "capture": capture_json(capture, job), "log_tail": _log_tail(job)}


def _accepted(job: AnalysisJob) -> JSONResponse:
    return JSONResponse(jsonable_encoder(job_json(job)), status_code=202)


@router.post("/{job_id}/retry", status_code=202)
def retry_job(job_id: int, request: Request, db: Session = Depends(get_db),
              _me: Signed = Depends(require(Permission.JOBS_CONTROL))):
    job = svc.retry(db, request.app.state.bus, job_id)
    wake_runner(request)
    return _accepted(job)


@router.post("/{job_id}/cancel", status_code=202)
def cancel_job(job_id: int, request: Request, db: Session = Depends(get_db),
               _me: Signed = Depends(require(Permission.JOBS_CONTROL))):
    return _accepted(svc.cancel(db, request.app.state.bus, job_id))
