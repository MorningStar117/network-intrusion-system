"""Small repository helpers (plain SQL, parameterised)."""

from __future__ import annotations

from .database import Database, utc_now


def start_capture_session(db: Database, interface_id: str) -> int:
    return db.execute("INSERT INTO capture_sessions(interface_id, started_at) VALUES (?, ?)",
                      (interface_id, utc_now()))


def end_capture_session(db: Database, session_id: int, captured: int, processed: int,
                        dropped: int, notes: str | None = None) -> None:
    db.execute("UPDATE capture_sessions SET stopped_at=?, captured_count=?, processed_count=?, "
               "dropped_count=?, notes=? WHERE session_id=?",
               (utc_now(), captured, processed, dropped, notes, session_id))
