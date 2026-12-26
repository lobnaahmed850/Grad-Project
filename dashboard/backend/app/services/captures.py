"""Receiving, storing and deleting capture files.

Upload path, one pass over the bytes:
    request stream ──multipart parser──> data\\captures\\.incoming\\<random>.part
                                          │  SHA-256 and size computed while writing
                                          │  first 64 KB checked: PCAP/PCAPNG? Ethernet? (wrong files stop early)
    duplicate SHA-256?  → delete .part, 409
    otherwise           → rename to data\\captures\\<sha256>.pcap[ng], insert capture (+ queued job), commit
Any failure removes the .part file, so nothing partial is left on disk or in the database.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import uuid
from dataclasses import dataclass
from pathlib import Path

from python_multipart.multipart import MultipartParser, parse_options_header
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from starlette.requests import Request

from ..config import Settings
from ..errors import ApiError
from ..events import record
from ..models import AlertFlow, AnalysisJob, Capture, Flow, PipelineRun
from ..pcap_format import SNIFF_BYTES, CaptureFormatError, CaptureInfo, could_be_capture, sniff
from .alerts import refresh_alerts

log = logging.getLogger(__name__)

INCOMING = ".incoming"
ACTIVE_STATES = ("indexing", "extracting", "classifying", "storing")   # a job working on the file right now
FILE_FIELD = "file"
_MULTIPART_SLACK = 1024 * 1024      # Content-Length also counts boundaries and part headers


@dataclass
class Received:
    part_path: Path
    file_name: str
    size: int
    sha256: str
    info: CaptureInfo


def incoming_dir(settings: Settings) -> Path:
    path = settings.capture_path / INCOMING
    path.mkdir(parents=True, exist_ok=True)
    return path


def clean_incoming(settings: Settings) -> int:
    """Removes half-received uploads left by a crash or a closed browser (run at startup)."""
    removed = 0
    for part in incoming_dir(settings).glob("*.part"):
        part.unlink(missing_ok=True)
        removed += 1
    return removed


def safe_file_name(raw: str) -> str:
    """Keeps only the last path component and printable characters: never used as a path, only shown."""
    name = re.split(r"[\\/]", raw or "")[-1]
    name = "".join(ch for ch in name if ch.isprintable()).strip().strip(".")
    return name[:255] or "capture"


def _too_large(settings: Settings) -> ApiError:
    return ApiError(413, "too_large", f"The file is larger than the {settings.max_upload_mb} MB limit "
                    "(NG_MAX_UPLOAD_MB in backend\\.env).")


# --- receiving --------------------------------------------------------------------------------
class _FilePart:
    """State of the multipart parse; the callbacks below fill it."""

    def __init__(self, settings: Settings):
        self.settings = settings
        self.part_path = incoming_dir(settings) / f"{uuid.uuid4().hex}.part"
        self.handle = None
        self.in_file = self.seen = False
        self.file_name = ""
        self.size = 0
        self.sha = hashlib.sha256()
        self.head = bytearray()
        self.info: CaptureInfo | None = None
        self._headers: dict[bytes, bytes] = {}
        self._field = self._value = b""

    # header callbacks
    def on_part_begin(self):
        self._headers, self._field, self._value = {}, b"", b""

    def on_header_field(self, data, start, end):
        self._field += data[start:end]

    def on_header_value(self, data, start, end):
        self._value += data[start:end]

    def on_header_end(self):
        self._headers[self._field.lower()] = self._value
        self._field = self._value = b""

    def on_headers_finished(self):
        _kind, params = parse_options_header(self._headers.get(b"content-disposition", b""))
        name = params.get(b"name", b"").decode("utf-8", "replace")
        if name == FILE_FIELD and b"filename" in params and not self.seen:
            self.in_file = True
            self.file_name = safe_file_name(params[b"filename"].decode("utf-8", "replace"))
            self.handle = open(self.part_path, "wb")

    # data callbacks
    def on_part_data(self, data, start, end):
        if not self.in_file:
            return
        chunk = data[start:end]
        self.size += len(chunk)
        if self.size > self.settings.max_upload_bytes:
            raise _too_large(self.settings)
        self.handle.write(chunk)
        self.sha.update(chunk)
        if self.info is None:
            self.head += chunk[: SNIFF_BYTES - len(self.head)]
            if not could_be_capture(bytes(self.head)):
                sniff(bytes(self.head), complete=False)          # raises "not a capture" right away
            if len(self.head) >= SNIFF_BYTES:
                self.info = sniff(bytes(self.head), complete=False)

    def on_part_end(self):
        if not self.in_file:
            return
        self.in_file, self.seen = False, True
        self.handle.close()
        if self.info is None:                                    # file shorter than 64 KB
            self.info = sniff(bytes(self.head), complete=True)

    def callbacks(self) -> dict:
        names = ("on_part_begin", "on_header_field", "on_header_value", "on_header_end", "on_headers_finished",
                 "on_part_data", "on_part_end")
        return {name: getattr(self, name) for name in names}

    def discard(self):
        if self.handle and not self.handle.closed:
            self.handle.close()
        self.part_path.unlink(missing_ok=True)


async def receive_upload(request: Request, settings: Settings) -> Received:
    kind, params = parse_options_header(request.headers.get("content-type", ""))
    if kind != b"multipart/form-data" or not params.get(b"boundary"):
        raise ApiError(415, "unsupported_media_type",
                       f"Send the capture as multipart/form-data, in a field named '{FILE_FIELD}'.")
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > settings.max_upload_bytes + _MULTIPART_SLACK:
        raise _too_large(settings)                               # refuse before reading a single byte

    part = _FilePart(settings)
    parser = MultipartParser(params[b"boundary"], part.callbacks())
    try:
        async for chunk in request.stream():
            parser.write(chunk)
        parser.finalize()
    except CaptureFormatError as exc:
        part.discard()
        raise ApiError(exc.status, exc.code, exc.message) from None
    except ApiError:
        part.discard()
        raise
    except Exception as exc:                                     # broken multipart, client went away...
        part.discard()
        log.warning("Upload failed while receiving: %s", exc)
        raise ApiError(400, "bad_upload", "The upload was interrupted or is not valid multipart data.") from None
    if not part.seen:
        part.discard()
        raise ApiError(400, "no_file", f"No file was sent. Put the capture in a form field named '{FILE_FIELD}'.")
    return Received(part.part_path, part.file_name, part.size, part.sha.hexdigest(), part.info)


# --- storing ----------------------------------------------------------------------------------
def _duplicate(existing: Capture) -> ApiError:
    return ApiError(409, "duplicate_capture",
                    f"This capture was already uploaded as '{existing.file_name}' (capture {existing.id}). "
                    "To analyse it again, use Retry on its job.",
                    {"capture_id": existing.id, "file_name": existing.file_name})


def register_capture(db: Session, settings: Settings, received: Received, username: str | None,
                     auto_analyze: bool, bus=None) -> tuple[Capture, AnalysisJob | None]:
    existing = db.scalar(select(Capture).where(Capture.sha256 == received.sha256))
    if existing:
        received.part_path.unlink(missing_ok=True)
        raise _duplicate(existing)

    stored_name = f"{received.sha256}.{received.info.format}"
    final = settings.capture_path / stored_name
    os.replace(received.part_path, final)
    try:
        capture = Capture(file_name=received.file_name, path=stored_name, sha256=received.sha256,
                          size_bytes=received.size, format=received.info.format, uploaded_by=username)
        db.add(capture)
        db.flush()
        job = None
        if auto_analyze:
            job = AnalysisJob(capture_id=capture.id, state="queued", progress=0)
            db.add(job)
            db.flush()
        record(db, "capture", {"action": "added", "capture": capture_json(capture, job)}, bus)
        if job is not None:
            record(db, "job", job_json(job, capture.file_name), bus)
        db.commit()
    except IntegrityError:
        # Two identical uploads at the same moment: the other one won. Its row owns the (identical) file.
        db.rollback()
        winner = db.scalar(select(Capture).where(Capture.sha256 == received.sha256))
        if winner is None:
            final.unlink(missing_ok=True)
            raise
        raise _duplicate(winner) from None
    except Exception:
        db.rollback()
        final.unlink(missing_ok=True)
        raise
    log.info("Capture %s stored: %s, %s bytes, sha256 %s, by %s%s", capture.id, capture.file_name,
             capture.size_bytes, capture.sha256, username, f", job {job.id} queued" if job else "")
    return capture, job


def capture_file(settings: Settings, capture: Capture) -> Path:
    return settings.capture_path / capture.path


# --- deleting ---------------------------------------------------------------------------------
def delete_capture(db: Session, settings: Settings, capture: Capture, bus=None) -> dict:
    # First write = SQLite's write lock: from here until commit the job runner can't claim this capture's jobs.
    db.execute(update(AnalysisJob).where(AnalysisJob.capture_id == capture.id, AnalysisJob.state == "queued")
               .values(state="cancelled"))
    busy = db.scalars(select(AnalysisJob.id).where(AnalysisJob.capture_id == capture.id,
                                                   AnalysisJob.state.in_(ACTIVE_STATES))).all()
    if busy:
        db.rollback()
        raise ApiError(409, "capture_busy", f"Job {busy[0]} is analysing this capture right now. "
                       "Cancel the job first, then delete the capture.", {"job_ids": list(busy)})
    job_ids = db.scalars(select(AnalysisJob.id).where(AnalysisJob.capture_id == capture.id)).all()
    alert_ids = db.scalars(
        select(AlertFlow.alert_id).distinct()
        .join(Flow, Flow.id == AlertFlow.flow_id)
        .join(PipelineRun, PipelineRun.id == Flow.run_id)
        .join(AnalysisJob, AnalysisJob.id == PipelineRun.job_id)
        .where(AnalysisJob.capture_id == capture.id)).all()
    path = capture_file(settings, capture)

    db.delete(capture)            # the database cascades: jobs, runs, flows, alert links, packet index
    db.flush()
    alerts = refresh_alerts(db, alert_ids)
    record(db, "capture", {"action": "deleted", "id": capture.id, "file_name": capture.file_name,
                           "alerts_deleted": alerts["deleted"], "alerts_updated": alerts["updated"]}, bus)
    db.commit()

    # Files go only after the database commit: a failed commit must leave the capture intact.
    problems = []
    try:
        path.unlink(missing_ok=True)
    except OSError as exc:
        problems.append(f"{path.name}: {exc}")
    for job_id in job_ids:
        work = settings.work_path / f"job-{job_id}"
        if work.exists():
            shutil.rmtree(work, ignore_errors=True)
    if problems:
        log.warning("Capture %s deleted from the database, but files remain: %s", capture.id, problems)
    log.info("Capture %s (%s) deleted; %s alerts removed, %s updated", capture.id, capture.file_name,
             alerts["deleted"], alerts["updated"])
    return alerts


# --- JSON -------------------------------------------------------------------------------------
def _ms(ts: float | None) -> float | None:
    return None if ts is None else round(ts * 1000, 3)


def job_json(job: AnalysisJob, capture_file_name: str | None = None) -> dict:
    data = {"id": job.id, "capture_id": job.capture_id, "state": job.state, "progress": job.progress,
            "attempt": job.attempt, "cancel_requested": job.cancel_requested, "created_at": job.created_at,
            "started_at": job.started_at, "finished_at": job.finished_at, "error": job.error}
    if capture_file_name is not None:
        data["capture_file_name"] = capture_file_name
    return data


def capture_json(capture: Capture, latest_job: AnalysisJob | None = None, with_jobs: bool = False) -> dict:
    data = {"id": capture.id, "file_name": capture.file_name, "size_bytes": capture.size_bytes,
            "sha256": capture.sha256, "format": capture.format, "packet_count": capture.packet_count,
            "total_bytes": capture.total_bytes, "snap_length": capture.snap_length,
            "warnings": json.loads(capture.index_warnings) if capture.index_warnings else [],
            "first_ts_ms": _ms(capture.first_ts), "last_ts_ms": _ms(capture.last_ts),
            "uploaded_at": capture.uploaded_at, "uploaded_by": capture.uploaded_by,
            "latest_job": job_json(latest_job) if latest_job else None}
    if with_jobs:
        data["jobs"] = [job_json(j) for j in sorted(capture.jobs, key=lambda j: j.id, reverse=True)]
    return data
