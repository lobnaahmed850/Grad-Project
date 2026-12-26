"""Network Traffic page, and the classification runs ("sessions" in the dashboard).

    GET /api/flows                ?capture_id=&run_id=&alert_id=&status=benign|malicious&label=&proto=&src_ip=&dst_ip=
                                  &ip=&port=&from_ms=&to_ms=&q=&sort=&limit=&offset=                        Tier 1+
    GET /api/flows/{id}           one flow, its run, capture and alerts                                       Tier 1+
    GET /api/flows/{id}/packets   the flow's packets from the capture's packet index                         Tier 2+
    GET /api/runs                 ?capture_id=   classification runs, newest first                            Tier 1+
"""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy import Integer, cast, func, select
from sqlalchemy.orm import Session

from ..deps import get_db, require
from ..models import AnalysisJob, Capture, Flow, PacketIndex, PipelineRun
from ..permissions import Permission
from ..services import flows as svc
from ..services.accounts import Signed
from ..services.packets import indexed_capture, packet_row_json
from .common import Page, order_by, page_json, page_params, paginate, paginate_rows

router = APIRouter(prefix="/api/flows", tags=["flows"])
runs_router = APIRouter(prefix="/api/runs", tags=["flows"])

SORTS = {"ts": Flow.ts, "id": Flow.id, "bytes": Flow.bytes, "packets": Flow.packets, "duration": Flow.duration,
         "src_ip": Flow.src_ip, "dst_ip": Flow.dst_ip, "label": Flow.label, "protocol": Flow.protocol}
PACKET_SORTS = {"no": PacketIndex.packet_no, "ts": PacketIndex.ts, "length": PacketIndex.original_len}


def flow_filters(capture_id: int | None = None, run_id: int | None = None,
                 alert_id: str | None = Query(None, max_length=16),
                 status: Literal["benign", "malicious"] | None = None,
                 label: str | None = Query(None, max_length=100, description="exact label"),
                 proto: str | None = Query(None, max_length=16, description="TCP, UDP, ICMP, ..."),
                 src_ip: str | None = Query(None, max_length=45), dst_ip: str | None = Query(None, max_length=45),
                 ip: str | None = Query(None, max_length=45, description="source or destination contains"),
                 port: int | None = Query(None, ge=0, le=65535, description="source or destination port"),
                 from_ms: float | None = Query(None, description="flow start at or after (epoch ms)"),
                 to_ms: float | None = Query(None, description="flow start at or before (epoch ms)"),
                 q: str | None = Query(None, max_length=200, description="label, IP or flow id contains")) -> svc.FlowFilters:
    return svc.FlowFilters(capture_id=capture_id, run_id=run_id, alert_id=alert_id or None, status=status,
                           label=label or None, proto=proto or None, src_ip=src_ip or None, dst_ip=dst_ip or None,
                           ip=ip or None, port=port, from_ms=from_ms, to_ms=to_ms, q=q or None)


@router.get("")
def list_flows(filters: svc.FlowFilters = Depends(flow_filters),
               sort: str | None = Query(None, description="ts (default, oldest first), id, bytes, packets, duration, "
                                                          "src_ip, dst_ip, label, protocol; - = descending"),
               page: Page = Depends(page_params), db: Session = Depends(get_db),
               _me: Signed = Depends(require(Permission.VIEW))):
    query = filters.apply(svc.flow_query()).order_by(order_by(sort, SORTS, "ts"), Flow.id)
    rows, total = paginate_rows(db, query, page)
    return page_json([svc.flow_json(flow, capture_id) for flow, capture_id in rows], total, page)


@router.get("/{flow_id}")
def get_flow(flow_id: int, db: Session = Depends(get_db), _me: Signed = Depends(require(Permission.VIEW))):
    return svc.flow_detail(db, flow_id)


@router.get("/{flow_id}/packets")
def flow_packets(flow_id: int, sort: str | None = Query(None, description="no (default), ts, length"),
                 page: Page = Depends(page_params), db: Session = Depends(get_db),
                 _me: Signed = Depends(require(Permission.PACKETS_VIEW))):
    flow, _run, capture = svc.get_flow(db, flow_id)
    indexed_capture(db, capture.id)
    query = svc.flow_packets_query(flow, capture.id).order_by(order_by(sort, PACKET_SORTS, "no"), PacketIndex.packet_no)
    rows, total = paginate(db, query, page)
    return {**page_json([packet_row_json(r) for r in rows], total, page),
            "flow": svc.flow_json(flow, capture.id), "capture_id": capture.id}


@runs_router.get("")
def list_runs(capture_id: int | None = None, page: Page = Depends(page_params), db: Session = Depends(get_db),
              _me: Signed = Depends(require(Permission.VIEW))):
    counts = select(Flow.run_id.label("run_id"), func.count().label("flows"),
                    func.sum(cast(Flow.status == "malicious", Integer)).label("malicious")) \
        .group_by(Flow.run_id).subquery()
    query = select(PipelineRun, Capture, counts.c.flows, counts.c.malicious) \
        .join(AnalysisJob, AnalysisJob.id == PipelineRun.job_id).join(Capture, Capture.id == AnalysisJob.capture_id) \
        .outerjoin(counts, counts.c.run_id == PipelineRun.id).order_by(PipelineRun.id.desc())
    if capture_id is not None:
        query = query.where(Capture.id == capture_id)
    rows, total = paginate_rows(db, query, page)
    return page_json([{**svc.run_json(run, capture), "flows": flows or 0, "malicious": malicious or 0}
                      for run, capture, flows, malicious in rows], total, page)
