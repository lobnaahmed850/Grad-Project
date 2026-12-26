"""The FastAPI application. Start it with:  python -m app"""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI

from . import __version__
from .api import alerts, auth, captures, flows, health, jobs, packets, settings as settings_api, stats, stream, users
from .config import Settings, get_settings
from .db import make_engine, make_session_factory, session_scope
from .errors import install_error_handlers
from .events import EventBus, prune as prune_events
from .jobs.runner import JobRunner, recover_interrupted
from .logging_setup import setup_logging
from .migrations import head_revision, upgrade_to_head
from .services.accounts import LoginThrottle, purge_old_sessions
from .services.captures import clean_incoming
from .services.topology import load_topology, sync_topology

log = logging.getLogger("app")


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        settings.ensure_dirs()
        setup_logging(settings)
        upgrade_to_head(settings)
        engine = make_engine(settings)
        app.state.settings = settings
        app.state.engine = engine
        app.state.session_factory = make_session_factory(engine)
        app.state.head_revision = head_revision(settings)
        app.state.topology = load_topology(settings.topology_path)
        for db in session_scope(app.state.session_factory):
            sync_topology(db, app.state.topology)
        app.state.login_throttle = LoginThrottle(settings.login_max_failures, settings.login_lock_minutes * 60)
        for db in session_scope(app.state.session_factory):
            purged = purge_old_sessions(db, settings)
        if purged:
            log.info("Removed %s ended sign-in sessions", purged)
        if stale := clean_incoming(settings):
            log.info("Removed %s unfinished uploads", stale)
        recovered = recover_interrupted(app.state.session_factory)
        if any(recovered.values()):
            log.info("Jobs interrupted by the last shutdown: %s queued again, %s cancelled",
                     recovered["requeued"], recovered["cancelled"])
        app.state.bus = EventBus(app.state.session_factory)
        app.state.stream_tickets = stream.TicketStore()
        for db in session_scope(app.state.session_factory):
            if pruned := prune_events(db):
                log.info("Removed %s old live-update events", pruned)
        app.state.runner = JobRunner(settings, app.state.session_factory, app.state.bus)
        if settings.job_worker:
            app.state.runner.start()
        log.info("NetGuard backend %s ready on %s:%s, database %s", __version__, settings.host,
                 settings.port, settings.db_path)
        yield
        if settings.job_worker:
            app.state.runner.stop()       # a running job is queued again and restarts next time
        engine.dispose()
        log.info("NetGuard backend stopped")

    app = FastAPI(title="NetGuard offline-analysis backend", version=__version__, lifespan=lifespan,
                  # /docs remembers the token after "Authorize" (in this browser's local storage) across reloads
                  swagger_ui_parameters={"persistAuthorization": True})
    install_error_handlers(app)
    app.include_router(health.router)
    app.include_router(auth.router)
    app.include_router(users.router)
    app.include_router(settings_api.router)
    app.include_router(captures.router)
    app.include_router(jobs.router)
    app.include_router(packets.router)
    app.include_router(flows.router)
    app.include_router(flows.runs_router)
    app.include_router(alerts.router)
    app.include_router(stats.router)
    app.include_router(stream.router)
    return app
