"""/health, /api/settings and the shared error format."""


def assert_error(response, status, code):
    assert response.status_code == status
    body = response.json()
    assert set(body) == {"error"}
    assert body["error"]["code"] == code
    assert isinstance(body["error"]["message"], str) and body["error"]["message"]
    return body["error"]


# --- /health ---------------------------------------------------------------
def test_health_ok(client):
    body = client.get("/health").json()
    assert body["status"] == "ok"
    assert body["database"] == {"ok": True, "schema_revision": "0006", "up_to_date": True}
    assert body["pipeline"]["ready"] is False
    assert set(body["pipeline"]["checks"].values()) == {"not set"}


def test_health_reports_missing_pipeline_files(settings, tmp_path):
    from fastapi.testclient import TestClient
    from app.main import create_app

    python = tmp_path / "python.exe"
    python.write_text("")
    settings = settings.model_copy(update={"pipeline_python": python, "model_path": tmp_path / "nope.pkl"})
    with TestClient(create_app(settings)) as c:
        checks = c.get("/health").json()["pipeline"]["checks"]
    assert checks["pipeline_python"] == "ok"
    assert checks["model_path"] == "missing"
    assert checks["pipeline_script"] == "not set"


# --- /api/settings ---------------------------------------------------------
def test_settings_defaults(client, users):
    assert client.get("/api/settings", headers=users["tier1"]).json() == {
        "analyst_name": "Analyst", "refresh_interval_s": 30, "auto_analyze": True, "default_page_size": 100}


def test_settings_partial_update_is_stored(client, db, users):
    h = users["tier3"]
    r = client.put("/api/settings", headers=h, json={"refresh_interval_s": 60, "auto_analyze": False})
    assert r.status_code == 200
    assert r.json()["refresh_interval_s"] == 60
    assert r.json()["analyst_name"] == "Analyst"           # untouched keys keep their value
    assert client.get("/api/settings", headers=h).json()["auto_analyze"] is False
    from app.models import Setting
    assert db.get(Setting, "refresh_interval_s").value == "60"


def test_settings_rejects_unknown_key(client, users):
    err = assert_error(client.put("/api/settings", headers=users["tier3"], json={"colour": "red"}), 422,
                       "validation_error")
    assert err["details"][0]["field"] == "colour"


def test_settings_rejects_out_of_range(client, users):
    h = users["tier3"]
    err = assert_error(client.put("/api/settings", headers=h, json={"refresh_interval_s": 1}), 422, "validation_error")
    assert err["details"][0]["field"] == "refresh_interval_s"
    assert client.get("/api/settings", headers=h).json()["refresh_interval_s"] == 30   # nothing stored


def test_settings_rejects_non_json(client, users):
    r = client.put("/api/settings", content=b"not json", headers={**users["tier3"], "content-type": "application/json"})
    assert_error(r, 422, "validation_error")


# --- error format -------------------------------------------------------------
def test_unknown_endpoint_uses_error_format(client):
    assert_error(client.get("/api/nothing-here"), 404, "not_found")


def test_wrong_method_uses_error_format(client):
    assert_error(client.delete("/health"), 405, "method_not_allowed")


def test_unexpected_error_is_500_and_logged(settings):
    from fastapi.testclient import TestClient
    from app.main import create_app

    app = create_app(settings)

    @app.get("/boom")
    def boom():
        raise RuntimeError("kaboom")

    with TestClient(app, raise_server_exceptions=False) as c:
        err = assert_error(c.get("/boom"), 500, "internal_error")
    assert "kaboom" not in err["message"]                   # internals are not leaked to the browser
    log_text = (settings.log_path / "errors.log").read_text(encoding="utf-8")
    assert "kaboom" in log_text and "/boom" in log_text


def test_log_files_are_created(client, settings):
    client.get("/health")
    assert (settings.log_path / "backend.log").exists()
    assert "NetGuard backend" in (settings.log_path / "backend.log").read_text(encoding="utf-8")
