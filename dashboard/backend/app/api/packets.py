"""Packet Analyzer (Tier 2+). Packets of an indexed capture.

    GET /api/captures/{id}/packets          ?ip=&port=&proto=&q=&stream=&sort=&limit=&offset=
    GET /api/captures/{id}/packets/{no}     one packet decoded from the file, with its bytes in hex
    GET /api/captures/{id}/streams/{key}    one conversation (Follow stream); key URL-encoded, e.g. TCP%7C10.10.1.11%3A40000%7C...
    GET /api/captures/{id}/stats            totals, protocols, top talkers, ports, packets over time (same filters)

A capture whose job hasn't finished indexing answers 409 "not_indexed".
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import Settings
from ..deps import get_db, get_settings_dep, require
from ..errors import not_found
from ..models import PacketIndex
from ..permissions import Permission
from ..services import packets as svc
from ..services.accounts import Signed
from .common import Page, order_by, page_json, page_params, paginate

router = APIRouter(prefix="/api/captures", tags=["packets"])
can_view = require(Permission.PACKETS_VIEW)

SORTS = {"no": PacketIndex.packet_no, "ts": PacketIndex.ts, "length": PacketIndex.original_len,
         "protocol": PacketIndex.protocol, "src_ip": PacketIndex.src_ip, "dst_ip": PacketIndex.dst_ip}


def packet_filters(ip: str | None = Query(None, max_length=45, description="part of the source or destination IP"),
                   port: int | None = Query(None, ge=0, le=65535, description="source or destination port"),
                   proto: str | None = Query(None, max_length=40, description="Protocol column, e.g. TCP, DNS, TLS"),
                   q: str | None = Query(None, max_length=200, description="text in the Info column"),
                   stream: str | None = Query(None, max_length=200, description="conversation key")) -> svc.PacketFilters:
    return svc.PacketFilters(ip=ip or None, port=port, proto=proto or None, q=q or None, stream=stream or None)


def _list(db: Session, capture_id: int, filters: svc.PacketFilters, sort: str | None, page: Page) -> dict:
    query = filters.apply(select(PacketIndex), capture_id).order_by(order_by(sort, SORTS, "no"), PacketIndex.packet_no)
    rows, total = paginate(db, query, page)
    return page_json([svc.packet_row_json(r) for r in rows], total, page)


@router.get("/{capture_id}/packets")
def list_packets(capture_id: int, filters: svc.PacketFilters = Depends(packet_filters),
                 sort: str | None = Query(None, description="no, ts, length, protocol, src_ip, dst_ip; - = descending"),
                 page: Page = Depends(page_params), db: Session = Depends(get_db), _me: Signed = Depends(can_view)):
    capture = svc.indexed_capture(db, capture_id)
    return {**_list(db, capture_id, filters, sort, page), "capture": svc.capture_packet_info(capture)}


@router.get("/{capture_id}/packets/{packet_no}")
def get_packet(capture_id: int, packet_no: int, db: Session = Depends(get_db),
               settings: Settings = Depends(get_settings_dep), _me: Signed = Depends(can_view)):
    return svc.packet_detail(db, settings, svc.indexed_capture(db, capture_id), packet_no)


@router.get("/{capture_id}/streams/{key}")
def get_stream(capture_id: int, key: str, sort: str | None = Query(None), page: Page = Depends(page_params),
               db: Session = Depends(get_db), _me: Signed = Depends(can_view)):
    capture = svc.indexed_capture(db, capture_id)
    summary = svc.stream_summary(db, capture, key)
    if summary is None:
        raise not_found(f"Conversation {key} in capture {capture_id}")
    return {"stream": summary, **_list(db, capture_id, svc.PacketFilters(stream=key), sort, page)}


@router.get("/{capture_id}/stats")
def get_stats(capture_id: int, filters: svc.PacketFilters = Depends(packet_filters), db: Session = Depends(get_db),
              _me: Signed = Depends(can_view)):
    capture = svc.indexed_capture(db, capture_id)
    return {"capture": svc.capture_packet_info(capture), **svc.packet_stats(db, capture, filters)}
