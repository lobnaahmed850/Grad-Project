"""Rotating log files in logs\\: backend.log (everything) and errors.log (warnings and up)."""
from __future__ import annotations

import logging
import sys
from logging.handlers import RotatingFileHandler

from .config import Settings

FORMAT = "%(asctime)s %(levelname)-7s %(name)s: %(message)s"
_MARK = "_netguard_handler"


def setup_logging(settings: Settings) -> None:
    settings.log_path.mkdir(parents=True, exist_ok=True)
    root = logging.getLogger()
    root.setLevel(settings.log_level)

    # Replace only our own handlers, so calling this twice (tests, reload) adds no duplicates.
    for handler in [h for h in root.handlers if getattr(h, _MARK, False)]:
        root.removeHandler(handler)
        handler.close()

    formatter = logging.Formatter(FORMAT)
    handlers: list[logging.Handler] = [
        RotatingFileHandler(settings.log_path / "backend.log", maxBytes=settings.log_max_bytes,
                            backupCount=settings.log_backup_count, encoding="utf-8"),
        RotatingFileHandler(settings.log_path / "errors.log", maxBytes=settings.log_max_bytes,
                            backupCount=settings.log_backup_count, encoding="utf-8"),
        logging.StreamHandler(sys.stderr),
    ]
    handlers[1].setLevel(logging.WARNING)
    for handler in handlers:
        handler.setFormatter(formatter)
        setattr(handler, _MARK, True)
        root.addHandler(handler)
