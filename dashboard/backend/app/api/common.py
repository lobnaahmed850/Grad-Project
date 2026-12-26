"""Shared list parameters: limit / offset / sort, and the list response shape.

    GET /api/whatever?limit=50&offset=100&sort=-uploaded_at
    -> {"items": [...], "total": 1234, "limit": 50, "offset": 100}

`sort` is a field name; a leading "-" means descending. Only the fields an endpoint allows are accepted.
"""
from __future__ import annotations

from dataclasses import dataclass

from fastapi import Query
from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session

from ..errors import ApiError

MAX_LIMIT = 1000


@dataclass
class Page:
    limit: int
    offset: int


def page_params(limit: int = Query(100, ge=1, le=MAX_LIMIT, description="rows per page"),
                offset: int = Query(0, ge=0, description="rows to skip")) -> Page:
    return Page(limit, offset)


def order_by(sort: str | None, allowed: dict, default: str):
    """Turns "-size" into the ORDER BY for the allowed column; unknown fields are a 422."""
    sort = (sort or default).strip()
    descending = sort.startswith("-")
    field = sort.lstrip("-+")
    if field not in allowed:
        raise ApiError(422, "validation_error", f"Can't sort by '{field}'.",
                       [{"field": "sort", "problem": f"use one of: {', '.join(sorted(allowed))} (prefix - for descending)"}])
    column = allowed[field]
    return column.desc() if descending else column.asc()


def paginate(db: Session, query: Select, page: Page) -> tuple[list, int]:
    total = db.scalar(select(func.count()).select_from(query.order_by(None).subquery()))
    items = db.scalars(query.limit(page.limit).offset(page.offset)).all()
    return list(items), total


def page_json(items: list, total: int, page: Page) -> dict:
    return {"items": items, "total": total, "limit": page.limit, "offset": page.offset}


def paginate_rows(db: Session, query: Select, page: Page) -> tuple[list, int]:
    """Like paginate(), for queries that select more than one thing (rows instead of objects)."""
    total = db.scalar(select(func.count()).select_from(query.order_by(None).subquery()))
    rows = db.execute(query.limit(page.limit).offset(page.offset)).all()
    return list(rows), total


def split_list(text: str | None, allowed: tuple[str, ...], field: str) -> list[str] | None:
    """"open,acknowledged" -> ["open", "acknowledged"]; unknown values are a 422. None/"" -> None."""
    if not text:
        return None
    values = [v.strip() for v in text.split(",") if v.strip()]
    bad = [v for v in values if v not in allowed]
    if bad:
        raise ApiError(422, "validation_error", f"Unknown {field}: {', '.join(bad)}.",
                       [{"field": field, "problem": f"use one or more of: {', '.join(allowed)} (comma-separated)"}])
    return values
