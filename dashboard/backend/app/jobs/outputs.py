"""Removing what a job produced. Called before a job runs (re-analysis replaces earlier results) and after it
fails or is cancelled (nothing partial is ever left)."""
from __future__ import annotations

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from ..models import AlertFlow, Capture, Flow, PacketIndex, PipelineRun
from ..services.alerts import refresh_alerts


def reset_outputs(db: Session, job_id: int, capture_id: int) -> None:
    # Pipeline results of this job: runs -> flows -> alert links (database cascade), then fix the alerts.
    alert_ids = db.scalars(select(AlertFlow.alert_id).distinct()
                           .join(Flow, Flow.id == AlertFlow.flow_id)
                           .join(PipelineRun, PipelineRun.id == Flow.run_id)
                           .where(PipelineRun.job_id == job_id)).all()
    db.execute(delete(PipelineRun).where(PipelineRun.job_id == job_id))
    refresh_alerts(db, alert_ids)
    # Packet index of the capture, and the numbers the indexer fills in.
    db.execute(delete(PacketIndex).where(PacketIndex.capture_id == capture_id))
    db.execute(update(Capture).where(Capture.id == capture_id)
               .values(packet_count=None, first_ts=None, last_ts=None, total_bytes=None, snap_length=None,
                       index_warnings=None))
