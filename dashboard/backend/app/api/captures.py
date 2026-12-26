"""Data Sources page: capture files.

    POST   /api/captures/upload   multipart, field "file"      Tier 2+   201 {"capture", "job"}
    GET    /api/captures          ?q=&sort=&limit=&offset=     Tier 1+
    GET    /api/captures/{id}     with all its jobs            Tier 1+
    DELETE /api/captures/{id}                                  Tier 3    204
    POST   /api/captures/{id}/analyze  start a job (when auto_analyze was off)   Tier 2+   201
    GET    /api/captures/{id}/file     the capture file itself (the PCAP page reads it)   Tier 2+
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse
from fastapi.encoders import jsonable_encoder
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import Settings
from ..deps import get_db, get_settings_dep, require
from ..errors import not_found
from ..models import AnalysisJob, Capture
from ..permissions import Permission
from ..services import captures as svc
from ..services import jobs as job_svc
from ..services.accounts import Signed
from .common import Page, order_by, page_json, page_params, paginate
from .jobs import wake_runner
from .settings import read_settings

router = APIRouter(prefix="/api/captures", tags=["captures"])

SORTS = {"uploaded_at": Capture.uploaded_at, "file_name": Capture.file_name, "size": Capture.size_bytes,
         "id": Capture.id, "first_ts": Capture.first_ts}


@router.post("/upload", status_code=201,
             openapi_extra={"requestBody": {"required": True, "content": {"multipart/form-data": {"schema": {
                 "type": "object", "required": ["file"],
                 "properties": {"file": {"type": "string", "format": "binary"}}}}}}})
async def upload(request: Request, me: Signed = Depends(require(Permission.CAPTURES_UPLOAD)),
                 db: Session = Depends(get_db), settings: Settings = Depends(get_settings_dep)):
    """Upload a .pcap or .pcapng file (Ethernet). Analysis is queued at once unless auto_analyze is off."""
    received = await svc.receive_upload(request, settings)
    try:
        auto = (await run_in_threadpool(read_settings, db)).auto_analyze
        capture, job = await run_in_threadpool(svc.register_capture, db, settings, received, me.user.username, auto,
                                               request.app.state.bus)
    finally:
        received.part_path.unlink(missing_ok=True)     # already moved on success; removed on any failure
    if job is not None:
        wake_runner(request)
    body = {"capture": svc.capture_json(capture, job), "job": svc.job_json(job) if job else None}
    return JSONResponse(jsonable_encoder(body), status_code=201)


def _latest_jobs(db: Session, capture_ids: list[int]) -> dict[int, AnalysisJob]:
    latest: dict[int, AnalysisJob] = {}
    if capture_ids:
        for job in db.scalars(select(AnalysisJob).where(AnalysisJob.capture_id.in_(capture_ids))
                              .order_by(AnalysisJob.id.desc())):
            latest.setdefault(job.capture_id, job)
    return latest


@router.get("")
def list_captures(q: str | None = Query(None, max_length=200, description="part of the file name"),
                  sort: str | None = Query(None, description="uploaded_at, file_name, size, id, first_ts; - = descending"),
                  page: Page = Depends(page_params), db: Session = Depends(get_db),
                  _me: Signed = Depends(require(Permission.VIEW))):
    query = select(Capture).order_by(order_by(sort, SORTS, "-uploaded_at"), Capture.id.desc())
    if q:
        query = query.where(Capture.file_name.icontains(q, autoescape=True))
    items, total = paginate(db, query, page)
    latest = _latest_jobs(db, [c.id for c in items])
    return page_json([svc.capture_json(c, latest.get(c.id)) for c in items], total, page)


def _get(db: Session, capture_id: int) -> Capture:
    capture = db.get(Capture, capture_id)
    if capture is None:
        raise not_found(f"Capture {capture_id}")
    return capture


@router.get("/{capture_id}")
def get_capture(capture_id: int, db: Session = Depends(get_db), _me: Signed = Depends(require(Permission.VIEW))):
    capture = _get(db, capture_id)
    latest = max(capture.jobs, key=lambda j: j.id, default=None)
    return svc.capture_json(capture, latest, with_jobs=True)


@router.get("/{capture_id}/file", response_class=FileResponse,
            responses={200: {"content": {"application/vnd.tcpdump.pcap": {}}, "description": "the capture file"}})
def capture_file(capture_id: int, db: Session = Depends(get_db), settings: Settings = Depends(get_settings_dep),
                 _me: Signed = Depends(require(Permission.PACKETS_VIEW))):
    """The stored file, byte for byte, for the dashboard's PCAP page (it decodes packets in the browser)."""
    capture = _get(db, capture_id)
    path = settings.capture_path / capture.path
    if not path.is_file():
        raise not_found(f"The file of capture {capture_id}")
    return FileResponse(path, media_type="application/vnd.tcpdump.pcap", filename=capture.file_name)


@router.delete("/{capture_id}", status_code=204)
def delete_capture(capture_id: int, request: Request, db: Session = Depends(get_db),
                   settings: Settings = Depends(get_settings_dep),
                   _me: Signed = Depends(require(Permission.CAPTURES_DELETE))):
    svc.delete_capture(db, settings, _get(db, capture_id), request.app.state.bus)
    return Response(status_code=204)


@router.post("/{capture_id}/analyze", status_code=201)
def analyze_capture(capture_id: int, request: Request, db: Session = Depends(get_db),
                    _me: Signed = Depends(require(Permission.JOBS_CONTROL))):
    job = job_svc.start_analysis(db, request.app.state.bus, _get(db, capture_id))
    wake_runner(request)
    return JSONResponse(jsonable_encoder(svc.job_json(job)), status_code=201)
