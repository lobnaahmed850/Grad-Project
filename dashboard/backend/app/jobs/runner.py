"""The job runner: one background thread that runs queued jobs one at a time, oldest first.

    queued ──claim──> indexing ──> (extracting ──> classifying ──> storing, later) ──> done
       ^                 │ JobError / crash ─────────────────────────────────────────> failed     (error saved)
       │                 │ cancel requested ─────────────────────────────────────────> cancelled
       └─────────────────┘ server shutting down / restarted mid-job: back to queued, runs again from the start

Rules that keep the data clean:
  * Claiming is one conditional UPDATE (... WHERE state = 'queued'), so a job can't start twice, and a capture
    deleted at the same moment can't be claimed.
  * Before a job runs, earlier results of it are removed (re-analysis replaces them). After a failure, cancel or
    shutdown they are removed again: no partial data is ever left.
  * Every step writes in its own short transaction, so the API keeps working while a job runs.
"""
from __future__ import annotations

import logging
import threading
import time
import traceback
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from sqlalchemy import or_, select, update
from sqlalchemy.orm import Session, sessionmaker

from ..config import Settings
from ..events import EventBus
from ..models import AnalysisJob, Capture, utcnow
from ..services.captures import ACTIVE_STATES, job_json
from .outputs import reset_outputs
from .stages import JobError, Stage, default_stages

log = logging.getLogger(__name__)

PROGRESS_EVERY_S = 0.5     # progress is written to the database at most this often
CANCEL_CHECK_EVERY_S = 0.25


class JobCancelled(Exception):
    pass


class RunnerStopping(Exception):
    pass


@dataclass(frozen=True)
class CaptureRef:
    """What a stage needs to know about the capture, read once when the job starts."""
    id: int
    file_name: str
    path: str
    sha256: str
    size_bytes: int
    format: str


class JobLog:
    """data\\work\\job-<id>\\job.log: one file per job, appended to on every attempt."""

    def __init__(self, path: Path, job_id: int):
        self.path, self.job_id = path, job_id
        path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, message: str, level: int = logging.INFO) -> None:
        stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with open(self.path, "a", encoding="utf-8") as handle:
            handle.write(f"{stamp} {message}\n")
        log.log(level, "job %s: %s", self.job_id, message.splitlines()[0] if message else "")


class JobContext:
    """Handed to each stage: progress, cancel checks, the job log, and where the files are."""

    def __init__(self, runner: "JobRunner", job_id: int, capture: CaptureRef, stage: Stage, job_log: JobLog):
        self._runner, self.job_id, self.capture, self.stage, self._log = runner, job_id, capture, stage, job_log
        self.settings = runner.settings
        self.session_factory = runner.session_factory
        self.capture_path = runner.settings.capture_path / capture.path
        self.work_dir = runner.settings.work_path / f"job-{job_id}"

    def progress(self, fraction: float) -> None:
        fraction = min(max(fraction, 0.0), 1.0)
        self._runner._report_progress(self.job_id, round(self.stage.start + (self.stage.end - self.stage.start) * fraction))

    def check_cancel(self) -> None:
        self._runner._check_cancel(self.job_id)

    def log(self, message: str) -> None:
        self._log.write(message)


class JobRunner:
    def __init__(self, settings: Settings, session_factory: sessionmaker[Session], bus: EventBus,
                 stages: list[Stage] | None = None):
        self.settings, self.session_factory, self.bus = settings, session_factory, bus
        self.stages = stages if stages is not None else default_stages()
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_progress: dict[int, float] = {}
        self._last_cancel_check: dict[int, float] = {}
        self.current_job_id: int | None = None

    # --- thread ------------------------------------------------------------------------------
    def start(self) -> None:
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="job-runner", daemon=True)
        self._thread.start()
        log.info("Job runner started")

    def stop(self, timeout: float = 30) -> None:
        self._stop.set()
        self._wake.set()
        if self._thread:
            self._thread.join(timeout)
            if self._thread.is_alive():
                log.warning("Job runner did not stop within %s s", timeout)
        log.info("Job runner stopped")

    def wake(self) -> None:
        """Look for queued jobs now instead of at the next poll (called after an upload or a retry)."""
        self._wake.set()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                worked = self.run_once()
            except Exception:
                log.exception("Job runner error")
                worked = False
            if not worked:
                self._wake.wait(self.settings.job_poll_seconds)
                self._wake.clear()

    # --- one job -------------------------------------------------------------------------------
    def run_once(self) -> bool:
        """Runs the oldest queued job to its end. Returns False when there was nothing to do."""
        claimed = self._claim()
        if claimed is None:
            return False
        job_id, capture, attempt = claimed
        job_log = JobLog(self.settings.work_path / f"job-{job_id}" / "job.log", job_id)
        self.current_job_id = job_id
        stage = self.stages[0]
        started = time.monotonic()
        try:
            job_log.write(f"Attempt {attempt} started: capture {capture.id} '{capture.file_name}'")
            self._in_session(lambda db: reset_outputs(db, job_id, capture.id))
            for index, stage in enumerate(self.stages):
                if index:
                    self._set_state(job_id, stage.state, stage.start)
                job_log.write(f"Stage {stage.state} started")
                stage.run(JobContext(self, job_id, capture, stage, job_log))
                self._check_cancel(job_id, force=True)
            self._finish(job_id, "done", progress=100)
            job_log.write(f"Done in {time.monotonic() - started:.1f} s")
        except JobCancelled:
            self._clean_up(job_id, capture, job_log)
            self._finish(job_id, "cancelled")
            job_log.write(f"Cancelled during {stage.state}")
        except RunnerStopping:
            self._clean_up(job_id, capture, job_log)
            self._requeue(job_id)
            job_log.write(f"Server stopping during {stage.state}: job queued again, it will restart from the beginning")
        except JobError as exc:
            self._clean_up(job_id, capture, job_log)
            self._finish(job_id, "failed", error=str(exc))
            job_log.write(f"Failed during {stage.state}: {exc}", logging.WARNING)
        except Exception as exc:
            job_log.write(f"Crashed during {stage.state}:\n{traceback.format_exc()}", logging.ERROR)
            self._clean_up(job_id, capture, job_log)
            self._finish(job_id, "failed", error=f"Unexpected error during {stage.state}: "
                         f"{type(exc).__name__}: {exc}. Details are in the job log.")
        finally:
            self.current_job_id = None
            self._last_progress.pop(job_id, None)
            self._last_cancel_check.pop(job_id, None)
        return True

    def _clean_up(self, job_id: int, capture: CaptureRef, job_log: JobLog) -> None:
        try:
            self._in_session(lambda db: reset_outputs(db, job_id, capture.id))
        except Exception:
            job_log.write(f"Cleaning up partial results failed:\n{traceback.format_exc()}", logging.ERROR)

    # --- database steps (each its own short transaction) ---------------------------------------
    def _in_session(self, work):
        with self.session_factory() as db:
            result = work(db)
            db.commit()
            return result

    def _claim(self) -> tuple[int, CaptureRef, int] | None:
        first_state = self.stages[0].state
        with self.session_factory() as db:
            for job_id in db.scalars(select(AnalysisJob.id).where(AnalysisJob.state == "queued")
                                     .order_by(AnalysisJob.id).limit(5)):
                log_path = str(self.settings.work_path / f"job-{job_id}" / "job.log")
                claimed = db.execute(update(AnalysisJob)
                                     .where(AnalysisJob.id == job_id, AnalysisJob.state == "queued")
                                     .values(state=first_state, progress=0, started_at=utcnow(), finished_at=None,
                                             error=None, cancel_requested=False, log_path=log_path)).rowcount
                if not claimed:
                    continue                     # cancelled or deleted a moment ago: try the next one
                job = db.get(AnalysisJob, job_id)
                cap = db.get(Capture, job.capture_id)
                ref = CaptureRef(cap.id, cap.file_name, cap.path, cap.sha256, cap.size_bytes, cap.format)
                self._publish(db, job_id)
                return job_id, ref, job.attempt
        return None

    def _set_state(self, job_id: int, state: str, progress: int) -> None:
        with self.session_factory() as db:
            changed = db.execute(update(AnalysisJob)
                                 .where(AnalysisJob.id == job_id,
                                        or_(AnalysisJob.state != state, AnalysisJob.progress != progress))
                                 .values(state=state, progress=progress)).rowcount
            if changed:                          # e.g. two stages that both show "indexing" at 10 %
                self._publish(db, job_id)

    def _report_progress(self, job_id: int, progress: int) -> None:
        now = time.monotonic()
        if now - self._last_progress.get(job_id, 0) < PROGRESS_EVERY_S:
            return
        self._last_progress[job_id] = now
        with self.session_factory() as db:
            moved = db.execute(update(AnalysisJob).where(AnalysisJob.id == job_id, AnalysisJob.progress < progress)
                               .values(progress=progress)).rowcount
            if moved:                            # same number as before: nothing to announce
                self._publish(db, job_id)

    def _check_cancel(self, job_id: int, force: bool = False) -> None:
        if self._stop.is_set():
            raise RunnerStopping()
        now = time.monotonic()
        if not force and now - self._last_cancel_check.get(job_id, 0) < CANCEL_CHECK_EVERY_S:
            return
        self._last_cancel_check[job_id] = now
        with self.session_factory() as db:
            if db.scalar(select(AnalysisJob.cancel_requested).where(AnalysisJob.id == job_id)):
                raise JobCancelled()

    def _finish(self, job_id: int, state: str, progress: int | None = None, error: str | None = None) -> None:
        values = {"state": state, "finished_at": utcnow(), "error": error, "cancel_requested": False}
        if progress is not None:
            values["progress"] = progress
        with self.session_factory() as db:
            db.execute(update(AnalysisJob).where(AnalysisJob.id == job_id).values(**values))
            self._publish(db, job_id)

    def _requeue(self, job_id: int) -> None:
        with self.session_factory() as db:
            db.execute(update(AnalysisJob).where(AnalysisJob.id == job_id)
                       .values(state="queued", progress=0, started_at=None, finished_at=None))
            self._publish(db, job_id)

    def _publish(self, db: Session, job_id: int) -> None:
        """Records the job's new state with the change and commits both together."""
        job = db.get(AnalysisJob, job_id, populate_existing=True)
        if job is not None:
            self.bus.publish("job", job_json(job, job.capture.file_name), db)
        db.commit()


def recover_interrupted(session_factory: sessionmaker[Session]) -> dict[str, int]:
    """At startup: jobs left mid-run by a crash or power cut are queued again (or cancelled, if that was asked)."""
    counts = {"requeued": 0, "cancelled": 0}
    with session_factory() as db:
        for job in db.scalars(select(AnalysisJob).where(AnalysisJob.state.in_(ACTIVE_STATES))).all():
            reset_outputs(db, job.id, job.capture_id)        # whatever it had half-written goes
            if job.cancel_requested:
                job.state, job.finished_at = "cancelled", utcnow()
                counts["cancelled"] += 1
            else:
                job.state, job.progress, job.started_at, job.finished_at = "queued", 0, None, None
                counts["requeued"] += 1
            job.cancel_requested = False
        db.commit()
    return counts
