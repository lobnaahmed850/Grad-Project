"""Overview, Analytics, Devices, network map, topology and the filter choices.

Every endpoint takes the top bar's global filters (Frontend/src/hooks/useFilters.jsx):
    run_id      one classification run (the dashboard's "session")
    capture_id  flows of one capture
    range       all | 5m | 15m | 1h | 6h | 24h, counted back from the newest flow
    from_ms, to_ms   a time window (epoch ms); wins over range
    src_ip, dst_ip   part of the address
    proto       protocol, e.g. TCP
    label       exact label

    GET /api/overview                     Tier 1+
    GET /api/analytics                    Tier 2+
    GET /api/analytics/compare            ?mode=window|runs&run_a=&run_b=          Tier 2+
    GET /api/devices                      Tier 1+
    GET /api/devices/{ip}                 ?with_benign=true                        Tier 1+
    GET /api/map                          Tier 1+
    GET /api/topology                     segments, devices, capture point         Tier 1+
    GET /api/filters/options              runs, labels, protocols, time ranges     Tier 1+
"""
from __future__ import annotations

import ipaddress
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from ..deps import get_db, require
from ..errors import ApiError
from ..permissions import Permission
from ..services import stats as svc
from ..services.accounts import Signed

router = APIRouter(tags=["stats"])
can_view = require(Permission.VIEW)


def global_filters(run_id: int | None = None, capture_id: int | None = None,
                   range: Literal["all", "5m", "15m", "1h", "6h", "24h"] = "all",
                   from_ms: float | None = Query(None, description="window start, epoch ms"),
                   to_ms: float | None = Query(None, description="window end, epoch ms"),
                   src_ip: str | None = Query(None, max_length=45, description="part of the source address"),
                   dst_ip: str | None = Query(None, max_length=45, description="part of the destination address"),
                   proto: str | None = Query(None, max_length=16), label: str | None = Query(None, max_length=100)
                   ) -> svc.GlobalFilters:
    return svc.GlobalFilters(run_id=run_id, capture_id=capture_id, range=range, from_ms=from_ms, to_ms=to_ms,
                             src_ip=src_ip or None, dst_ip=dst_ip or None, proto=proto or None, label=label or None)


def topology(request: Request):
    return request.app.state.topology


@router.get("/api/overview")
def get_overview(gf: svc.GlobalFilters = Depends(global_filters), db: Session = Depends(get_db),
                 _me: Signed = Depends(can_view)):
    return svc.overview(db, gf)


@router.get("/api/analytics")
def get_analytics(gf: svc.GlobalFilters = Depends(global_filters), db: Session = Depends(get_db),
                  _me: Signed = Depends(require(Permission.ANALYTICS_VIEW))):
    return svc.analytics(db, gf)


@router.get("/api/analytics/compare")
def get_compare(mode: Literal["window", "runs"] = "window", run_a: int | None = None, run_b: int | None = None,
                gf: svc.GlobalFilters = Depends(global_filters), db: Session = Depends(get_db),
                _me: Signed = Depends(require(Permission.ANALYTICS_VIEW))):
    return svc.compare(db, gf, mode, run_a, run_b)


@router.get("/api/devices")
def get_devices(request: Request, gf: svc.GlobalFilters = Depends(global_filters), db: Session = Depends(get_db),
                _me: Signed = Depends(can_view)):
    return svc.device_rows(db, gf, topology(request))


@router.get("/api/devices/{ip}")
def get_device(ip: str, request: Request, with_benign: bool = False,
               gf: svc.GlobalFilters = Depends(global_filters), db: Session = Depends(get_db),
               _me: Signed = Depends(can_view)):
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError:
        raise ApiError(422, "validation_error", f"'{ip}' is not an IP address.",
                       [{"field": "ip", "problem": "use an IPv4 or IPv6 address"}]) from None
    return svc.device_detail(db, gf, topology(request), ip, with_benign)


@router.get("/api/map")
def get_map(request: Request, gf: svc.GlobalFilters = Depends(global_filters), db: Session = Depends(get_db),
            _me: Signed = Depends(can_view)):
    return svc.network_map(db, gf, topology(request))


@router.get("/api/topology")
def get_topology(request: Request, _me: Signed = Depends(can_view)):
    return topology(request).as_json()


@router.get("/api/filters/options")
def get_filter_options(db: Session = Depends(get_db), _me: Signed = Depends(can_view)):
    return svc.filter_options(db)
