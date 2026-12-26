"""Database tables (section 4 of the design).

Time conventions:
  * Network times (packet / flow / alert first+last seen) are epoch seconds as REAL,
    the same unit PCAP files use. The API converts to milliseconds for the dashboard.
  * Bookkeeping times (uploaded, job started/finished, events) are UTC datetimes.
"""
from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import (
    Boolean, CheckConstraint, DateTime, Float, ForeignKey, Index, Integer, String, Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

JOB_STATES = ("queued", "indexing", "extracting", "classifying", "storing", "done", "failed", "cancelled")
FLOW_STATUSES = ("benign", "malicious")
ALERT_STATUSES = ("open", "acknowledged", "closed")
ALERT_EVENT_KINDS = ("status", "note", "assign")
CAPTURE_FORMATS = ("pcap", "pcapng")


def utcnow() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


class Base(DeclarativeBase):
    pass


class Capture(Base):
    __tablename__ = "captures"
    __table_args__ = (CheckConstraint(_in("format", CAPTURE_FORMATS), name="ck_captures_format"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    file_name: Mapped[str] = mapped_column(String(255))            # name as uploaded
    path: Mapped[str] = mapped_column(String(1024), unique=True)   # file name inside the capture folder
    sha256: Mapped[str] = mapped_column(String(64), unique=True)   # catches duplicate uploads
    size_bytes: Mapped[int] = mapped_column(Integer)
    format: Mapped[str] = mapped_column(String(10))
    packet_count: Mapped[int | None] = mapped_column(Integer)      # filled by the indexer; None = not indexed
    total_bytes: Mapped[int | None] = mapped_column(Integer)       # sum of packet lengths on the wire
    snap_length: Mapped[int | None] = mapped_column(Integer)
    index_warnings: Mapped[str | None] = mapped_column(Text)       # JSON list, e.g. "capture cut off"
    first_ts: Mapped[float | None] = mapped_column(Float)
    last_ts: Mapped[float | None] = mapped_column(Float)
    uploaded_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    uploaded_by: Mapped[str | None] = mapped_column(String(32))    # username

    jobs: Mapped[list[AnalysisJob]] = relationship(back_populates="capture", cascade="all, delete-orphan",
                                                   passive_deletes=True)


class AnalysisJob(Base):
    __tablename__ = "analysis_jobs"
    __table_args__ = (
        CheckConstraint(_in("state", JOB_STATES), name="ck_analysis_jobs_state"),
        CheckConstraint("progress BETWEEN 0 AND 100", name="ck_analysis_jobs_progress"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    capture_id: Mapped[int] = mapped_column(ForeignKey("captures.id", ondelete="CASCADE"), index=True)
    state: Mapped[str] = mapped_column(String(20), default="queued", index=True)
    progress: Mapped[int] = mapped_column(Integer, default=0)
    attempt: Mapped[int] = mapped_column(Integer, default=1)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(DateTime)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime)
    error: Mapped[str | None] = mapped_column(Text)
    log_path: Mapped[str | None] = mapped_column(String(1024))

    capture: Mapped[Capture] = relationship(back_populates="jobs")
    runs: Mapped[list[PipelineRun]] = relationship(back_populates="job", cascade="all, delete-orphan",
                                                   passive_deletes=True)


class PipelineRun(Base):
    __tablename__ = "pipeline_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("analysis_jobs.id", ondelete="CASCADE"), index=True)
    extractor_version: Mapped[str | None] = mapped_column(String(100))
    model_name: Mapped[str | None] = mapped_column(String(200))
    model_version: Mapped[str | None] = mapped_column(String(100))
    started_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime)
    duration_s: Mapped[float | None] = mapped_column(Float)

    job: Mapped[AnalysisJob] = relationship(back_populates="runs")


class Flow(Base):
    __tablename__ = "flows"
    __table_args__ = (
        CheckConstraint(_in("status", FLOW_STATUSES), name="ck_flows_status"),
        UniqueConstraint("run_id", "flow_key", name="uq_flows_run_flow_key"),
        Index("ix_flows_run_ts", "run_id", "ts"),
        Index("ix_flows_src_dst", "src_ip", "dst_ip"),
        Index("ix_flows_ts", "ts", "id"),       # newest-first lists (the dashboard loads the newest flows)
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("pipeline_runs.id", ondelete="CASCADE"))
    flow_key: Mapped[str] = mapped_column(String(200))        # the pipeline's own flow ID
    ts: Mapped[float | None] = mapped_column(Float)            # flow start, epoch seconds
    src_ip: Mapped[str] = mapped_column(String(45))
    src_port: Mapped[int | None] = mapped_column(Integer)
    dst_ip: Mapped[str] = mapped_column(String(45))
    dst_port: Mapped[int | None] = mapped_column(Integer)
    protocol: Mapped[str] = mapped_column(String(16), index=True)
    duration: Mapped[float | None] = mapped_column(Float)      # seconds
    packets: Mapped[int | None] = mapped_column(Integer)
    bytes: Mapped[int | None] = mapped_column(Integer)
    label: Mapped[str] = mapped_column(String(100), index=True)  # exactly as the model wrote it
    status: Mapped[str] = mapped_column(String(10), index=True)
    confidence: Mapped[float | None] = mapped_column(Float)    # only if the model gives one
    conversation_key: Mapped[str] = mapped_column(String(120), index=True)


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (CheckConstraint(_in("status", ALERT_STATUSES), name="ck_alerts_status"),)

    id: Mapped[str] = mapped_column(String(16), primary_key=True)   # ALR-xxxxxx, same rule as the dashboard
    key: Mapped[str] = mapped_column(String(300), unique=True)      # label|src_ip|dst_ip
    label: Mapped[str] = mapped_column(String(100), index=True)
    src_ip: Mapped[str] = mapped_column(String(45), index=True)
    dst_ip: Mapped[str] = mapped_column(String(45), index=True)
    ports: Mapped[str] = mapped_column(Text, default="[]")          # JSON list of destination ports
    severity: Mapped[str | None] = mapped_column(String(10))        # only if the model gives one
    first_seen: Mapped[float | None] = mapped_column(Float)
    last_seen: Mapped[float | None] = mapped_column(Float)
    flow_count: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(15), default="open", index=True)
    assignee: Mapped[str | None] = mapped_column(String(100))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)


class AlertFlow(Base):
    __tablename__ = "alert_flows"

    alert_id: Mapped[str] = mapped_column(ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True)
    flow_id: Mapped[int] = mapped_column(ForeignKey("flows.id", ondelete="CASCADE"), primary_key=True, index=True)


class AlertEvent(Base):
    __tablename__ = "alert_events"
    __table_args__ = (CheckConstraint(_in("kind", ALERT_EVENT_KINDS), name="ck_alert_events_kind"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    alert_id: Mapped[str] = mapped_column(ForeignKey("alerts.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(10))
    old_value: Mapped[str | None] = mapped_column(String(100))
    new_value: Mapped[str | None] = mapped_column(String(100))
    text: Mapped[str | None] = mapped_column(Text)
    author: Mapped[str | None] = mapped_column(String(100))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class PacketIndex(Base):
    __tablename__ = "packet_index"
    __table_args__ = (Index("ix_packet_index_conv", "capture_id", "conversation_key"),)

    capture_id: Mapped[int] = mapped_column(ForeignKey("captures.id", ondelete="CASCADE"), primary_key=True)
    packet_no: Mapped[int] = mapped_column(Integer, primary_key=True)   # 1-based, like Wireshark
    byte_offset: Mapped[int] = mapped_column(Integer)                   # where the packet data starts
    ts: Mapped[float] = mapped_column(Float)
    captured_len: Mapped[int] = mapped_column(Integer)
    original_len: Mapped[int] = mapped_column(Integer)
    protocol: Mapped[str | None] = mapped_column(String(16))
    src_ip: Mapped[str | None] = mapped_column(String(45))
    src_port: Mapped[int | None] = mapped_column(Integer)
    dst_ip: Mapped[str | None] = mapped_column(String(45))
    dst_port: Mapped[int | None] = mapped_column(Integer)
    info: Mapped[str | None] = mapped_column(String(300))
    conversation_key: Mapped[str | None] = mapped_column(String(120))


class Segment(Base):
    __tablename__ = "segments"

    id: Mapped[str] = mapped_column(String(50), primary_key=True)
    name: Mapped[str] = mapped_column(String(100))
    subnet: Mapped[str] = mapped_column(String(50))
    role: Mapped[str | None] = mapped_column(String(200))


class Device(Base):
    __tablename__ = "devices"

    id: Mapped[str] = mapped_column(String(50), primary_key=True)
    name: Mapped[str] = mapped_column(String(100))
    type: Mapped[str] = mapped_column(String(20))
    segment_id: Mapped[str | None] = mapped_column(ForeignKey("segments.id", ondelete="SET NULL"))
    ip: Mapped[str] = mapped_column(String(45), unique=True)
    interfaces: Mapped[str] = mapped_column(Text, default="{}")   # JSON {segment_id: ip}
    note: Mapped[str | None] = mapped_column(Text)


class Setting(Base):
    __tablename__ = "settings"

    key: Mapped[str] = mapped_column(String(100), primary_key=True)
    value: Mapped[str] = mapped_column(Text)                      # JSON-encoded
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)


# --- Authentication (phase 2) ----------------------------------------------------------------
TIERS = (1, 2, 3)


class User(Base):
    __tablename__ = "users"
    __table_args__ = (CheckConstraint("tier IN (1, 2, 3)", name="ck_users_tier"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(32), unique=True)     # stored lower-case
    name: Mapped[str] = mapped_column(String(100))                     # shown in the top bar
    password_hash: Mapped[str] = mapped_column(String(255))            # scrypt, never the password
    tier: Mapped[int] = mapped_column(Integer, default=1)              # 1 triage, 2 investigate, 3 senior
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False)     # may manage users, any tier
    disabled: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime)
    password_changed_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    sessions: Mapped[list[AuthSession]] = relationship(back_populates="user", cascade="all, delete-orphan",
                                                       passive_deletes=True)


class AuthSession(Base):
    """One signed-in browser. Only the SHA-256 of the token is stored, so a copied database gives no access."""
    __tablename__ = "auth_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime)            # absolute limit (12 h)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime)
    client_ip: Mapped[str | None] = mapped_column(String(45))

    user: Mapped[User] = relationship(back_populates="sessions")


# --- Live updates (phase 8) ------------------------------------------------------------------
class Event(Base):
    """One change the dashboard should hear about (job progress, new results, an alert changed, ...).
    Written in the same transaction as the change, so it exists only if the change was committed.
    AUTOINCREMENT: ids never come back after deletion, so a browser resuming from "last id N" is never confused;
    and with SQLite's single writer, ids follow commit order."""
    __tablename__ = "events"
    __table_args__ = {"sqlite_autoincrement": True}

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(String(20))
    data: Mapped[str] = mapped_column(Text)                       # JSON
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
