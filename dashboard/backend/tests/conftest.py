"""Every test gets its own temporary data and log folders, so the real data\\netguard.db is never touched."""
from __future__ import annotations

import shutil

import pytest
from fastapi.testclient import TestClient

from app import security
from app.config import Settings
from app.main import create_app
from app.services import accounts

PASSWORD = "correct-horse-1"
# One account per access level, created by the `users` fixture.
ACCOUNTS = {
    "tier1": dict(tier=1, is_admin=False),
    "tier2": dict(tier=2, is_admin=False),
    "tier3": dict(tier=3, is_admin=False),
    "admin": dict(tier=1, is_admin=True),   # admin flag on a Tier 1 account: manages users only
}


@pytest.fixture(autouse=True)
def fast_hashing(monkeypatch):
    """scrypt at full strength takes ~1 s per hash; tests use a cheap setting. Real runs are unaffected."""
    monkeypatch.setattr(security, "SCRYPT_N", 2**10)
    monkeypatch.setattr(security, "SCRYPT_P", 1)


@pytest.fixture(scope="session")
def migrated_db(tmp_path_factory):
    """One database migrated to the latest schema per test run; each test starts from a copy of it.
    (Running every migration for every test took ~1 s each.) test_database.py still checks a real run."""
    from app.migrations import upgrade_to_head
    folder = tmp_path_factory.mktemp("template")
    template = Settings(_env_file=None, data_dir=folder, log_dir=folder / "logs")
    upgrade_to_head(template)
    return template.db_path


@pytest.fixture
def settings(tmp_path, migrated_db, request) -> Settings:
    # _env_file=None: ignore backend\.env so tests don't depend on the developer's machine.
    # The job thread runs only in tests marked "worker"; the others drive jobs with runner.run_once().
    s = Settings(_env_file=None, data_dir=tmp_path / "data", log_dir=tmp_path / "logs",
                 job_worker="worker" in request.keywords, job_poll_seconds=0.1)
    if "fresh_db" not in request.keywords:
        s.db_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(migrated_db, s.db_path)
    return s


@pytest.fixture
def client(settings) -> TestClient:
    with TestClient(create_app(settings)) as test_client:   # "with" runs startup: dirs, logging, migrations
        yield test_client


@pytest.fixture
def db(client):
    """A session on the same database the client's app uses."""
    session = client.app.state.session_factory()
    try:
        yield session
    finally:
        session.close()


def login(client, username, password=PASSWORD):
    return client.post("/api/auth/login", json={"username": username, "password": password})


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def users(client) -> dict[str, dict]:
    """Creates t1, t2, t3 and admin, signs each in, and returns {name: auth headers}."""
    session = client.app.state.session_factory()
    for name, kw in ACCOUNTS.items():
        accounts.create_user(session, name, PASSWORD, name=f"User {name}", **kw)
    session.commit()
    session.close()
    headers = {}
    for name in ACCOUNTS:
        response = login(client, name)
        assert response.status_code == 200, response.text
        headers[name] = bearer(response.json()["token"])
    return headers
