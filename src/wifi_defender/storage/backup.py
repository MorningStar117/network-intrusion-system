"""Database backup and staged restore (SRS FR-104).

Backup uses SQLite's online backup API and verifies the copy. Restore is STAGED: the validated file is
placed next to the database and swapped in at the next start, before the database is opened, keeping the
previous database as a safety copy. The running connection is never overwritten.
"""

from __future__ import annotations

import logging
import os
import shutil
import sqlite3
from pathlib import Path

from ..core.exceptions import DatabaseError
from .database import Database, load_migrations

log = logging.getLogger(__name__)
PENDING = "restore_pending.db"


def backup_database(db: Database, dest: Path) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".tmp")
    if tmp.exists():
        tmp.unlink()
    target = sqlite3.connect(tmp)
    try:
        with db._lock:                     # noqa: SLF001 - serialise with writers
            db._conn.backup(target)        # noqa: SLF001
    finally:
        target.close()
    problems = _check(tmp)
    if problems:
        tmp.unlink(missing_ok=True)
        raise DatabaseError("backup verification failed: " + "; ".join(problems[:3]))
    os.replace(tmp, dest)
    return dest


def _check(path: Path) -> list[str]:
    try:
        c = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            out = [r[0] for r in c.execute("PRAGMA integrity_check") if r[0] != "ok"]
            has = c.execute("SELECT 1 FROM sqlite_master WHERE name='schema_migrations'").fetchone()
            if not has:
                return out + ["not a Wi-Fi Defender database"]
            v = c.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0] or 0
            if v > len(load_migrations()):
                out.append(f"backup is from a newer version (schema {v})")
            return out
        finally:
            c.close()
    except sqlite3.Error as exc:
        return [str(exc)]


def stage_restore(backup: Path, data_dir: Path) -> Path:
    problems = _check(backup)
    if problems:
        raise DatabaseError("cannot restore: " + "; ".join(problems[:3]))
    staged = data_dir / PENDING
    shutil.copy2(backup, staged)
    return staged


def apply_pending_restore(data_dir: Path, db_path: Path) -> bool:
    """Call before opening the database. Returns True if a restore was applied."""
    staged = data_dir / PENDING
    if not staged.exists():
        return False
    if _check(staged):
        staged.unlink()
        log.error("pending restore was invalid and has been discarded")
        return False
    if db_path.exists():
        shutil.copy2(db_path, db_path.with_suffix(".db.before_restore"))
    for ext in ("-wal", "-shm"):
        Path(str(db_path) + ext).unlink(missing_ok=True)
    os.replace(staged, db_path)
    log.warning("database restored from backup")
    return True
