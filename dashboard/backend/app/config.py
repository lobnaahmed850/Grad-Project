"""Settings read from backend/.env and the environment (prefix NG_).

Relative paths are resolved from the backend folder, so the server behaves the same
whichever folder it is started from.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="NG_",
        env_file=BACKEND_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Server
    host: str = "127.0.0.1"
    port: int = Field(8091, ge=1, le=65535)

    # Storage
    data_dir: Path = Path("data")
    db_file: Path = Path("netguard.db")
    capture_dir: Path = Path("captures")
    work_dir: Path = Path("work")
    max_upload_mb: int = Field(2048, ge=1)

    # Logging
    log_dir: Path = Path("logs")
    log_level: str = "INFO"
    log_max_bytes: int = Field(5 * 1024 * 1024, ge=1024)
    log_backup_count: int = Field(5, ge=0)

    # Sign-in (phase 2)
    session_idle_hours: float = Field(8, gt=0)       # signed out after this long without a request
    session_max_hours: float = Field(12, gt=0)       # and always after this long (one shift)
    login_max_failures: int = Field(5, ge=1)         # wrong passwords in a row before a lock
    login_lock_minutes: float = Field(15, gt=0)

    # Job runner (phase 4)
    job_worker: bool = True                          # false = no background thread (tests drive jobs by hand)
    job_poll_seconds: float = Field(2.0, gt=0)       # how often the idle worker looks for queued jobs

    # AI pipeline (later phase). Optional until then, so the server starts without them.
    pipeline_python: Path | None = None
    pipeline_script: Path | None = None
    pipeline_dir: Path | None = None
    model_path: Path | None = None
    pipeline_timeout_s: int = Field(1800, ge=1)

    # Results (phase 6). Comma-separated labels the model may write, e.g. "BENIGN,DDoS,PortScan".
    # Empty = any label is accepted. A result with a label outside the list is refused as a whole.
    known_labels: str = ""

    # Lab topology (phase 7): a JSON copy of the dashboard's Frontend/src/config/labTopology.js.
    topology_file: Path = Path("app/data/lab_topology.json")

    @field_validator("log_level")
    @classmethod
    def _upper_level(cls, value: str) -> str:
        value = value.upper()
        if value not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ValueError(f"unknown log level {value!r}")
        return value

    @field_validator("pipeline_python", "pipeline_script", "pipeline_dir", "model_path", mode="before")
    @classmethod
    def _empty_is_none(cls, value):
        return None if value in ("", None) else value

    @property
    def known_label_set(self) -> set[str]:
        return {label.strip() for label in self.known_labels.split(",") if label.strip()}

    # Resolved paths -------------------------------------------------------
    def _abs(self, path: Path, base: Path = BACKEND_DIR) -> Path:
        return path if path.is_absolute() else (base / path).resolve()

    @property
    def topology_path(self) -> Path:
        return self._abs(self.topology_file)

    @property
    def data_path(self) -> Path:
        return self._abs(self.data_dir)

    @property
    def db_path(self) -> Path:
        return self._abs(self.db_file, self.data_path)

    @property
    def capture_path(self) -> Path:
        return self._abs(self.capture_dir, self.data_path)

    @property
    def work_path(self) -> Path:
        return self._abs(self.work_dir, self.data_path)

    @property
    def log_path(self) -> Path:
        return self._abs(self.log_dir)

    @property
    def database_url(self) -> str:
        return f"sqlite:///{self.db_path.as_posix()}"

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024

    def ensure_dirs(self) -> None:
        for folder in (self.data_path, self.capture_path, self.work_path, self.log_path, self.db_path.parent):
            folder.mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    return Settings()
