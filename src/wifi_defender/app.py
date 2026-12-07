"""Application bootstrap: settings -> logging -> database. No Qt imports here (headless-safe)."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path

from . import __version__
from .core import paths
from .core.config import Settings
from .core.logging_config import configure_logging
from .storage.backup import apply_pending_restore
from .storage.database import Database

log = logging.getLogger(__name__)


@dataclass
class AppContext:
    settings: Settings
    database: Database
    log_file: Path
    schema_version: int
    warnings: list[str] = field(default_factory=list)

    def close(self) -> None:
        self.database.close()


def bootstrap(data_dir: Path | None = None) -> AppContext:
    """Create every foundation service. Raises DatabaseError/MigrationError if the database
    cannot be made usable (the caller must show that, never continue silently)."""
    warnings: list[str] = []
    settings, warning = Settings.load(paths.settings_path())
    if warning:
        warnings.append(warning)
    log_file = configure_logging(paths.log_dir(), settings.log_level)
    log.info("Wi-Fi Defender %s starting", __version__)
    db_path = data_dir / "wifi_defender.db" if data_dir else paths.database_path()
    if apply_pending_restore(db_path.parent, db_path):
        warnings.append("The database was restored from a backup at startup.")
    db = Database(db_path)
    try:
        version = db.migrate()
    except Exception:
        db.close()
        raise
    problems = db.integrity_check()
    if problems:
        warnings.append("Database integrity check reported problems: " + "; ".join(problems[:3]))
        log.error("integrity problems: %s", problems)
    return AppContext(settings, db, log_file, version, warnings)
