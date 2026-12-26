"""GET /health: is the server up, is the database reachable and migrated, is the pipeline configured."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy import text
from sqlalchemy.orm import Session

from .. import __version__
from ..config import Settings
from ..deps import get_db, get_settings_dep
from ..migrations import current_revision

router = APIRouter(tags=["system"])


def pipeline_checks(settings: Settings) -> dict:
    """Which of the AI pipeline's paths are set and exist. Jobs need all four (phase 5)."""
    checks = {}
    for name in ("pipeline_python", "pipeline_script", "pipeline_dir", "model_path"):
        path = getattr(settings, name)
        checks[name] = "not set" if path is None else ("ok" if path.exists() else "missing")
    return {"ready": all(v == "ok" for v in checks.values()), "checks": checks}


@router.get("/health")
def health(request: Request, db: Session = Depends(get_db), settings: Settings = Depends(get_settings_dep)):
    try:
        db.execute(text("SELECT 1"))
        revision = current_revision(request.app.state.engine)
        database = {"ok": True, "schema_revision": revision, "up_to_date": revision == request.app.state.head_revision}
    except Exception as exc:  # report, don't crash: health must always answer
        database = {"ok": False, "error": str(exc)}
    status = "ok" if database.get("ok") and database.get("up_to_date") else "degraded"
    return {"status": status, "version": __version__, "database": database, "pipeline": pipeline_checks(settings)}
