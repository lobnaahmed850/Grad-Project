"""Queries behind the Network Traffic and Alerts pages: filters, and the JSON shapes.

Filters follow the dashboard's own (Frontend/src/hooks/useFilters.jsx): run (the dashboard calls it "session"), a time
window, source / destination IP as a substring, protocol, label. Times in and out are epoch milliseconds,
as `tsMs` in the dashboard.
"""
from __future__ import annotations

import json
from dataclasses import dataclass

from sqlalchemy import Select, distinct, func, or_, select
from sqlalchemy.orm import Session

from ..errors import not_found
from ..models import Alert, AlertEvent, AlertFlow, AnalysisJob, Capture, Flow, PacketIndex, PipelineRun

TIME_SLACK_S = 0.001   # packets of a flow: from its start to start + duration, give or take 1 ms


def ms(ts: float | None) -> float | None:
    return None if ts is None else round(ts * 1000, 3)


def _s(value_ms: float | None) -> float | None:
    return None if value_ms is None else value_ms / 1000


def _contains(column, text: str):
    return column.contains(text.strip(), autoescape=True)


def runs_of_capture(capture_id: int) -> Select:
    return select(PipelineRun.id).join(AnalysisJob, AnalysisJob.id == PipelineRun.job_id) \
        .where(AnalysisJob.capture_id == capture_id)


# --- flows -------------------------------------------------------------------------------------------------
@dataclass
class FlowFilters:
    capture_id: int | None = None
    run_id: int | None = None
    alert_id: str | None = None
    status: str | None = None          # benign | malicious
    label: str | None = None
    proto: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    ip: str | None = None              # either end
    port: int | None = None            # either end
    from_ms: float | None = None
    to_ms: float | None = None
    q: str | None = None

    def apply(self, query: Select) -> Select:
        if self.capture_id is not None:
            query = query.where(Flow.run_id.in_(runs_of_capture(self.capture_id)))
        if self.run_id is not None:
            query = query.where(Flow.run_id == self.run_id)
        if self.alert_id:
            query = query.where(Flow.id.in_(select(AlertFlow.flow_id).where(AlertFlow.alert_id == self.alert_id)))
        if self.status:
            query = query.where(Flow.status == self.status)
        if self.label:
            query = query.where(Flow.label == self.label)
        if self.proto:
            query = query.where(func.upper(Flow.protocol) == self.proto.strip().upper())
        if self.src_ip:
            query = query.where(_contains(Flow.src_ip, self.src_ip))
        if self.dst_ip:
            query = query.where(_contains(Flow.dst_ip, self.dst_ip))
        if self.ip:
            query = query.where(or_(_contains(Flow.src_ip, self.ip), _contains(Flow.dst_ip, self.ip)))
        if self.port is not None:
            query = query.where(or_(Flow.src_port == self.port, Flow.dst_port == self.port))
        if self.from_ms is not None:
            query = query.where(Flow.ts >= _s(self.from_ms))
        if self.to_ms is not None:
            query = query.where(Flow.ts <= _s(self.to_ms))
        if self.q:
            text = self.q.strip()
            query = query.where(or_(Flow.label.icontains(text, autoescape=True), _contains(Flow.src_ip, text),
                                    _contains(Flow.dst_ip, text), _contains(Flow.flow_key, text)))
        return query


def flow_query() -> Select:
    """Flows with the capture they came from (flow -> run -> job -> capture)."""
    return select(Flow, AnalysisJob.capture_id).join(PipelineRun, PipelineRun.id == Flow.run_id) \
        .join(AnalysisJob, AnalysisJob.id == PipelineRun.job_id)


def flow_json(flow: Flow, capture_id: int | None) -> dict:
    return {"id": flow.id, "run_id": flow.run_id, "capture_id": capture_id, "flow_key": flow.flow_key,
            "ts_ms": ms(flow.ts), "src_ip": flow.src_ip, "src_port": flow.src_port, "dst_ip": flow.dst_ip,
            "dst_port": flow.dst_port, "protocol": flow.protocol,
            "duration_ms": None if flow.duration is None else round(flow.duration * 1000, 3),
            "packets": flow.packets, "bytes": flow.bytes, "label": flow.label, "status": flow.status,
            "confidence": flow.confidence, "conversation_key": flow.conversation_key}


def run_json(run: PipelineRun, capture: Capture | None = None) -> dict:
    data = {"id": run.id, "job_id": run.job_id, "extractor_version": run.extractor_version,
            "model_name": run.model_name, "model_version": run.model_version, "started_at": run.started_at,
            "finished_at": run.finished_at, "duration_s": run.duration_s}
    if capture is not None:
        data["capture_id"] = capture.id
        data["capture_file_name"] = capture.file_name
    return data


def get_flow(db: Session, flow_id: int) -> tuple[Flow, PipelineRun, Capture]:
    row = db.execute(select(Flow, PipelineRun, Capture).join(PipelineRun, PipelineRun.id == Flow.run_id)
                     .join(AnalysisJob, AnalysisJob.id == PipelineRun.job_id)
                     .join(Capture, Capture.id == AnalysisJob.capture_id).where(Flow.id == flow_id)).first()
    if row is None:
        raise not_found(f"Flow {flow_id}")
    return row[0], row[1], row[2]


def flow_detail(db: Session, flow_id: int) -> dict:
    flow, run, capture = get_flow(db, flow_id)
    alert_ids = db.scalars(select(AlertFlow.alert_id).where(AlertFlow.flow_id == flow.id).order_by(AlertFlow.alert_id)).all()
    return {**flow_json(flow, capture.id), "run": run_json(run),
            "capture": {"id": capture.id, "file_name": capture.file_name, "packet_count": capture.packet_count},
            "alert_ids": list(alert_ids), "packets_available": capture.packet_count is not None}


def flow_packets_query(flow: Flow, capture_id: int) -> Select:
    """The packets of one flow: same conversation in the same capture, between its start and end.
    (The same addresses and ports can carry several flows over time; the time window keeps them apart.)"""
    query = select(PacketIndex).where(PacketIndex.capture_id == capture_id,
                                      PacketIndex.conversation_key == flow.conversation_key)
    if flow.ts is not None:
        query = query.where(PacketIndex.ts >= flow.ts - TIME_SLACK_S)
        if flow.duration is not None:
            query = query.where(PacketIndex.ts <= flow.ts + flow.duration + TIME_SLACK_S)
    return query


# --- alerts ------------------------------------------------------------------------------------------------
@dataclass
class AlertFilters:
    statuses: list[str] | None = None
    label: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    ip: str | None = None
    assignee: str | None = None
    capture_id: int | None = None
    run_id: int | None = None
    from_ms: float | None = None
    to_ms: float | None = None
    q: str | None = None

    def apply(self, query: Select) -> Select:
        if self.statuses:
            query = query.where(Alert.status.in_(self.statuses))
        if self.label:
            query = query.where(Alert.label == self.label)
        if self.src_ip:
            query = query.where(_contains(Alert.src_ip, self.src_ip))
        if self.dst_ip:
            query = query.where(_contains(Alert.dst_ip, self.dst_ip))
        if self.ip:
            query = query.where(or_(_contains(Alert.src_ip, self.ip), _contains(Alert.dst_ip, self.ip)))
        if self.assignee is not None:
            query = query.where(Alert.assignee.is_(None) if self.assignee == "" else Alert.assignee == self.assignee)
        if self.capture_id is not None or self.run_id is not None:
            linked = select(AlertFlow.alert_id).join(Flow, Flow.id == AlertFlow.flow_id)
            if self.capture_id is not None:
                linked = linked.where(Flow.run_id.in_(runs_of_capture(self.capture_id)))
            if self.run_id is not None:
                linked = linked.where(Flow.run_id == self.run_id)
            query = query.where(Alert.id.in_(linked))
        # Alerts active in the window: seen at some point between from and to.
        if self.from_ms is not None:
            query = query.where(Alert.last_seen >= _s(self.from_ms))
        if self.to_ms is not None:
            query = query.where(Alert.first_seen <= _s(self.to_ms))
        if self.q:
            text = self.q.strip()
            query = query.where(or_(Alert.id.icontains(text, autoescape=True), Alert.label.icontains(text, autoescape=True),
                                    _contains(Alert.src_ip, text), _contains(Alert.dst_ip, text)))
        return query


def alert_totals():
    """Packets, bytes and runs per alert, summed over its flows (as groupAlerts() sums them)."""
    return select(AlertFlow.alert_id.label("alert_id"), func.sum(Flow.packets).label("packets"),
                  func.sum(Flow.bytes).label("bytes"), func.group_concat(distinct(Flow.run_id)).label("runs")) \
        .join(Flow, Flow.id == AlertFlow.flow_id).group_by(AlertFlow.alert_id).subquery()


def alert_query(totals) -> Select:
    return select(Alert, totals.c.packets, totals.c.bytes, totals.c.runs).outerjoin(totals, totals.c.alert_id == Alert.id)


def alert_json(alert: Alert, packets: int | None, bytes_: int | None, runs: str | None) -> dict:
    return {"id": alert.id, "key": alert.key, "label": alert.label, "severity": alert.severity,
            "src_ip": alert.src_ip, "dst_ip": alert.dst_ip, "ports": json.loads(alert.ports or "[]"),
            "first_seen_ms": ms(alert.first_seen), "last_seen_ms": ms(alert.last_seen),
            "flow_count": alert.flow_count, "packets": packets, "bytes": bytes_,
            "run_ids": sorted(int(r) for r in runs.split(",")) if runs else [],
            "status": alert.status, "assignee": alert.assignee, "created_at": alert.created_at,
            "updated_at": alert.updated_at}


def one_alert_json(db: Session, alert: Alert) -> dict:
    totals = alert_totals()
    row = db.execute(alert_query(totals).where(Alert.id == alert.id)).first()
    return alert_json(row[0], row[1], row[2], row[3])


def event_json(event: AlertEvent) -> dict:
    return {"id": event.id, "kind": event.kind, "old_value": event.old_value, "new_value": event.new_value,
            "text": event.text, "author": event.author, "created_at": event.created_at}


def alert_detail(db: Session, alert: Alert) -> dict:
    events = db.scalars(select(AlertEvent).where(AlertEvent.alert_id == alert.id)
                        .order_by(AlertEvent.created_at, AlertEvent.id)).all()
    captures = db.execute(
        select(Capture.id, Capture.file_name, Flow.run_id, func.count().label("flows"))
        .select_from(AlertFlow).join(Flow, Flow.id == AlertFlow.flow_id)
        .join(PipelineRun, PipelineRun.id == Flow.run_id).join(AnalysisJob, AnalysisJob.id == PipelineRun.job_id)
        .join(Capture, Capture.id == AnalysisJob.capture_id).where(AlertFlow.alert_id == alert.id)
        .group_by(Capture.id, Capture.file_name, Flow.run_id).order_by(Flow.run_id)).all()
    return {**one_alert_json(db, alert), "events": [event_json(e) for e in events],
            "captures": [{"capture_id": c.id, "file_name": c.file_name, "run_id": c.run_id, "flows": c.flows}
                         for c in captures]}
