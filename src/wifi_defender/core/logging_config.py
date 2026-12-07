"""Rotating file logging with secret redaction. Packet payloads must never be logged."""

from __future__ import annotations

import logging
import re
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path

_SECRET_PATTERNS = [
    re.compile(r"(?i)\b(password|passwd|pwd|token|secret|api[_-]?key|authorization)\b"
               r"(\s*[=:]\s*|\s+)(\"[^\"]*\"|'[^']*'|\S+)"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+"),
]
REDACTED = "[REDACTED]"


def redact(text: str) -> str:
    """Replace values that look like credentials with [REDACTED]."""
    # Bearer tokens first: otherwise the keyword rule would redact the word "Bearer" and
    # leave the token itself exposed.
    text = _SECRET_PATTERNS[1].sub(f"Bearer {REDACTED}", text)
    return _SECRET_PATTERNS[0].sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", text)


class RedactingFormatter(logging.Formatter):
    converter = staticmethod(time.gmtime)  # log timestamps are UTC, matching the 'Z' suffix

    def format(self, record: logging.LogRecord) -> str:
        return redact(super().format(record))


def configure_logging(log_dir: Path, level: str = "INFO") -> Path:
    """Install one rotating file handler on the root logger (idempotent). Returns the log file."""
    log_file = log_dir / "wifi_defender.log"
    root = logging.getLogger()
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    for h in list(root.handlers):
        if getattr(h, "_wifi_defender", False):
            root.removeHandler(h)
            h.close()
    handler = RotatingFileHandler(log_file, maxBytes=1_000_000, backupCount=5, encoding="utf-8")
    handler.setFormatter(
        RedactingFormatter("%(asctime)sZ %(levelname)s %(name)s: %(message)s", "%Y-%m-%dT%H:%M:%S")
    )
    handler._wifi_defender = True  # type: ignore[attr-defined]
    root.addHandler(handler)
    return log_file
