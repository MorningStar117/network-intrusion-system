"""Thread-safe SQLite wrapper with versioned, checksummed, atomic migrations.

Design rules (plan section 9): foreign keys ON, transactions for related writes, parameterised
queries only, UTC timestamps, integrity check available, and refusal to open a database written
by a NEWER application version (no silent downgrade).
"""

from __future__ import annotations

import hashlib
import logging
import re
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from importlib import resources
from pathlib import Path
from typing import Any

from ..core.exceptions import DatabaseError, MigrationError

log = logging.getLogger(__name__)
_MIGRATION_NAME = re.compile(r"^(\d{4})_([a-z0-9_]+)\.sql$")


def utc_now() -> str:
    """Current time as UTC ISO-8601 text with a 'Z' suffix (the only stored time format)."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def iso_from_epoch(ts: float) -> str:
    """Epoch seconds -> the stored UTC ISO-8601 'Z' format."""
    # Arithmetic from the epoch instead of fromtimestamp(): Windows raises OSError for dates before 1970.
    return (_EPOCH + timedelta(seconds=ts)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class Migration:
    def __init__(self, version: int, name: str, sql: str) -> None:
        self.version, self.name, self.sql = version, name, sql
        self.checksum = hashlib.sha256(sql.encode("utf-8")).hexdigest()


def load_migrations(directory: Path | None = None) -> list[Migration]:
    """Read migration files in version order; versions must be contiguous from 1."""
    if directory is None:
        files = [(r.name, r.read_text(encoding="utf-8"))
                 for r in resources.files("wifi_defender.storage.migrations").iterdir()
                 if r.name.endswith(".sql")]
    else:
        files = [(p.name, p.read_text(encoding="utf-8")) for p in directory.glob("*.sql")]
    migrations: list[Migration] = []
    for fname, sql in sorted(files):
        m = _MIGRATION_NAME.match(fname)
        if not m:
            raise MigrationError(f"bad migration filename: {fname}")
        migrations.append(Migration(int(m.group(1)), m.group(2), sql))
    for expected, mig in enumerate(migrations, start=1):
        if mig.version != expected:
            raise MigrationError(f"migration versions must be contiguous; got {mig.version} "
                                 f"where {expected} was expected")
    return migrations


class Database:
    """One serialized connection guarded by a re-entrant lock."""

    def __init__(self, path: Path | str) -> None:
        self.path = str(path)
        self._lock = threading.RLock()
        try:
            # isolation_level=None: we issue BEGIN/COMMIT ourselves for explicit transactions.
            self._conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        except sqlite3.Error as exc:
            raise DatabaseError(f"cannot open database '{self.path}': {exc}") from exc
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        if self.path != ":memory:":
            self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.execute("PRAGMA synchronous = NORMAL")

    # ---- access --------------------------------------------------------
    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Atomic unit of work: commit on success, roll back on any exception."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            else:
                self._conn.execute("COMMIT")

    def execute(self, sql: str, params: tuple[Any, ...] | dict[str, Any] = ()) -> int:
        """Run one write statement in its own transaction; returns lastrowid."""
        with self.transaction() as conn:
            return conn.execute(sql, params).lastrowid or 0

    def query(self, sql: str, params: tuple[Any, ...] | dict[str, Any] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, params).fetchall()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ---- schema versioning --------------------------------------------
    def schema_version(self) -> int:
        with self._lock:
            has = self._conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_migrations'"
            ).fetchone()
            if not has:
                return 0
            row = self._conn.execute("SELECT MAX(version) AS v FROM schema_migrations").fetchone()
            return int(row["v"] or 0)

    def migrate(self, migrations: list[Migration] | None = None) -> int:
        """Apply pending migrations atomically, one at a time. Returns the resulting version.

        Raises MigrationError if an applied migration's checksum changed, if the database is
        newer than this application, or if a migration fails (that migration is rolled back).
        """
        migrations = load_migrations() if migrations is None else migrations
        with self._lock:
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations ("
                "version INTEGER PRIMARY KEY, name TEXT NOT NULL, "
                "checksum TEXT NOT NULL, applied_at TEXT NOT NULL)"
            )
            applied = {r["version"]: r for r in self._conn.execute(
                "SELECT version, name, checksum FROM schema_migrations")}
            known = {m.version for m in migrations}
            newer = sorted(set(applied) - known)
            if newer:
                raise MigrationError(
                    f"database schema version {newer[-1]} is newer than this application "
                    f"supports ({max(known) if known else 0}); upgrade Wi-Fi Defender")
            for m in migrations:
                if m.version in applied:
                    if applied[m.version]["checksum"] != m.checksum:
                        raise MigrationError(
                            f"migration {m.version} ({m.name}) was modified after being applied")
                    continue
                self._apply(m)
            return self.schema_version()

    def _apply(self, m: Migration) -> None:
        # executescript() cannot take bind parameters; version/checksum/time are generated by this
        # code (an int, a hex digest and a timestamp), never from external input.
        name = re.sub(r"[^a-z0-9_]", "", m.name)
        script = (f"BEGIN IMMEDIATE;\n{m.sql}\n"
                  f"INSERT INTO schema_migrations(version, name, checksum, applied_at) "
                  f"VALUES ({int(m.version)}, '{name}', '{m.checksum}', '{utc_now()}');\nCOMMIT;")
        try:
            self._conn.executescript(script)
        except sqlite3.Error as exc:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK")
            raise MigrationError(f"migration {m.version} ({m.name}) failed: {exc}") from exc
        log.info("applied migration %04d_%s", m.version, m.name)

    # ---- health --------------------------------------------------------
    def integrity_check(self) -> list[str]:
        """Return problems found by SQLite's integrity and foreign-key checks (empty = healthy)."""
        with self._lock:
            problems = [r[0] for r in self._conn.execute("PRAGMA integrity_check")
                        if r[0] != "ok"]
            problems += [f"foreign key violation in {r[0]}" for r in
                         self._conn.execute("PRAGMA foreign_key_check")]
        return problems
