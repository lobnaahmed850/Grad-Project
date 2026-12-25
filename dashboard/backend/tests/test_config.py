from pathlib import Path

import pytest
from pydantic import ValidationError

from app.config import BACKEND_DIR, Settings


def test_defaults_match_the_design():
    s = Settings(_env_file=None)
    assert (s.host, s.port) == ("127.0.0.1", 8091)       # local only, not the 8090 service
    assert s.db_path == (BACKEND_DIR / "data" / "netguard.db").resolve()
    assert s.capture_path == (BACKEND_DIR / "data" / "captures").resolve()
    assert s.log_path == (BACKEND_DIR / "logs").resolve()
    assert s.pipeline_python is None


def test_environment_overrides(monkeypatch, tmp_path):
    monkeypatch.setenv("NG_PORT", "9999")
    monkeypatch.setenv("NG_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("NG_LOG_LEVEL", "debug")
    monkeypatch.setenv("NG_MODEL_PATH", "")               # empty = not set
    s = Settings(_env_file=None)
    assert s.port == 9999
    assert s.db_path == tmp_path / "netguard.db"
    assert s.log_level == "DEBUG"
    assert s.model_path is None


def test_env_file_is_read(tmp_path):
    env = tmp_path / ".env"
    env.write_text("NG_MAX_UPLOAD_MB=10\nNG_PIPELINE_TIMEOUT_S=60\n", encoding="utf-8")
    s = Settings(_env_file=env)
    assert s.max_upload_bytes == 10 * 1024 * 1024
    assert s.pipeline_timeout_s == 60


@pytest.mark.parametrize("key, value", [("port", 0), ("port", 70000), ("log_level", "LOUD"), ("max_upload_mb", 0)])
def test_bad_values_are_rejected(key, value):
    with pytest.raises(ValidationError):
        Settings(_env_file=None, **{key: value})


def test_ensure_dirs_creates_folders(tmp_path):
    s = Settings(_env_file=None, data_dir=tmp_path / "d", log_dir=tmp_path / "l")
    s.ensure_dirs()
    for folder in (s.data_path, s.capture_path, s.work_path, s.log_path):
        assert Path(folder).is_dir()
