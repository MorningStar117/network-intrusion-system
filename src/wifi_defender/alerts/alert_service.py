"""Event persistence, deduplication, lifecycle and search (SRS 4.7)."""

from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
import uuid
from collections.abc import Callable
from typing import Any

from ..core.config import Settings
from ..core.exceptions import WifiDefenderError
from ..detection.event_models import DetectionEvent, Severity
from ..discovery.inventory_service import InventoryService
from ..storage.database import Database, iso_from_epoch, utc_now
from .deduplication import OpenEvent, decide

log = logging.getLogger(__name__)
STATUSES = ("NEW", "ACKNOWLEDGED", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE")
OPEN_STATUSES = ("NEW", "ACKNOWLEDGED", "INVESTIGATING")
FLUSH_EVERY = 2.0


class AlertError(WifiDefenderError):
    pass


class AlertService:
    def __init__(self, db: Database, inventory: InventoryService, settings: Settings,
                 clock: Callable[[], float] = time.time) -> None:
        self.db, self.inv, self.settings, self.clock = db, inventory, settings, clock
        self._open: dict[str, OpenEvent] = {}
        self._lock = threading.RLock()
        self._listeners: list[Callable[[dict[str, Any], str], None]] = []
        self.handled = 0

    def add_listener(self, cb: Callable[[dict[str, Any], str], None]) -> None:
        self._listeners.append(cb)

    def _notify(self, kind: str, event_id: str) -> None:
        row = self.get(event_id)
        for cb in self._listeners:
            try:
                cb(row or {}, kind)
            except Exception:
                log.exception("alert listener failed")      # a notification failure never breaks detection

    @staticmethod
    def _key(raw: str) -> str:
        return hashlib.sha1(raw.encode("utf-8"), usedforsecurity=False).hexdigest()   # no names stored

    def _sanitize(self, e: DetectionEvent) -> tuple[str, dict[str, Any]]:
        desc, ev = e.description, dict(e.evidence)
        if not self.settings.store_dns_names and ev.get("qname"):
            desc = desc.replace(str(ev["qname"]), "[hidden]")
            ev["qname"] = "[not stored]"
        return desc, ev

    # ---- ingest --------------------------------------------------------
    def handle(self, e: DetectionEvent) -> str | None:
        self.handled += 1
        key = self._key(e.dedup_key)
        notify: tuple[str, str] | None = None
        with self._lock:
            st = self._open.get(key)
            still_open = True
            if st is not None:
                r = self.db.query("SELECT status FROM events WHERE event_id=?", (st.event_id,))
                still_open = bool(r) and r[0]["status"] in OPEN_STATUSES
            cooldown = self.settings.alert_cooldown_s
            action = decide(st, e.severity.rank, e.ts, cooldown, max(cooldown * 10, 300.0), still_open)
            if action == "new":
                event_id = self._insert(e, key)
                self._open[key] = OpenEvent(event_id, e.severity.rank, e.ts, e.ts, 0, self.clock())
                notify = ("new", event_id)
            else:
                assert st is not None
                event_id = st.event_id
                st.pending += 1
                st.last_ts = e.ts
                if action == "escalate":
                    desc, _ = self._sanitize(e)
                    self.db.execute("UPDATE events SET severity=?, description=?, last_seen=?, occurrences=occurrences+? "
                                    "WHERE event_id=?", (e.severity.value, desc, iso_from_epoch(e.ts),
                                                         st.pending, event_id))
                    st.pending, st.severity_rank, st.last_notified_ts = 0, e.severity.rank, e.ts
                    notify = ("escalated", event_id)
                elif action == "recurred":
                    self._write_pending(st, e.ts)
                    st.last_notified_ts = e.ts
                    notify = ("recurred", event_id)
                elif self.clock() - st.last_flush >= FLUSH_EVERY:
                    self._write_pending(st, e.ts)
        if notify:
            self._notify(*notify)
        return event_id

    def _write_pending(self, st: OpenEvent, ts: float) -> None:
        if st.pending:
            self.db.execute("UPDATE events SET occurrences=occurrences+?, last_seen=? WHERE event_id=?",
                            (st.pending, iso_from_epoch(ts), st.event_id))
            st.pending = 0
        st.last_flush = self.clock()

    def flush(self) -> None:
        with self._lock:
            for st in self._open.values():
                if st.pending:
                    self._write_pending(st, st.last_ts)

    def _insert(self, e: DetectionEvent, key: str) -> str:
        eid = str(uuid.uuid4())
        device_id = e.device_id or self.inv.find_device(mac=e.source_mac, ip=e.source_ip)
        desc, ev = self._sanitize(e)
        t = iso_from_epoch(e.ts)
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO events(event_id, first_seen, last_seen, occurrences, category, rule_id, "
                "detection_method, severity, status, device_id, source, target, description, "
                "recommended_step, limitations, score, dedup_key) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (eid, t, t, 1, e.category, e.rule_id, e.method, e.severity.value, "NEW", device_id,
                 e.source, e.target, desc, e.recommended_step or None, e.limitations or None, e.score, key))
            conn.execute("INSERT INTO event_evidence(event_id, evidence_type, evidence_json, source, observed_at) "
                         "VALUES (?,?,?,?,?)", (eid, "detection", json.dumps(ev, default=str), e.method, t))
        return eid

    # ---- lifecycle -----------------------------------------------------
    def set_status(self, event_id: str, status: str, actor: str, note: str = "") -> None:
        if status not in STATUSES:
            raise AlertError(f"invalid status {status}")
        if not actor.strip():
            raise AlertError("an actor is required")
        line = f"[{utc_now()}] {actor.strip()}: status -> {status}" + (f" - {note.strip()}" if note.strip() else "")
        with self.db.transaction() as conn:
            row = conn.execute("SELECT admin_notes FROM events WHERE event_id=?", (event_id,)).fetchone()
            if row is None:
                raise AlertError("unknown event")
            notes = (row["admin_notes"] + "\n" if row["admin_notes"] else "") + line
            conn.execute("UPDATE events SET status=?, admin_notes=? WHERE event_id=?", (status, notes, event_id))

    def add_note(self, event_id: str, actor: str, note: str) -> None:
        if not note.strip():
            return
        line = f"[{utc_now()}] {actor.strip() or 'operator'}: {note.strip()}"
        with self.db.transaction() as conn:
            row = conn.execute("SELECT admin_notes FROM events WHERE event_id=?", (event_id,)).fetchone()
            if row is None:
                raise AlertError("unknown event")
            conn.execute("UPDATE events SET admin_notes=? WHERE event_id=?",
                         ((row["admin_notes"] + "\n" if row["admin_notes"] else "") + line, event_id))

    # ---- queries -------------------------------------------------------
    def get(self, event_id: str) -> dict[str, Any] | None:
        r = self.db.query("SELECT e.*, d.display_name AS device_name FROM events e "
                          "LEFT JOIN devices d ON d.device_id=e.device_id WHERE e.event_id=?", (event_id,))
        if not r:
            return None
        row = dict(r[0])
        row["evidence"] = [dict(x) for x in self.db.query(
            "SELECT evidence_type, evidence_json, source, observed_at FROM event_evidence WHERE event_id=?",
            (event_id,))]
        return row

    def search(self, since: float | None = None, until: float | None = None,
               categories: list[str] | None = None, severities: list[str] | None = None,
               statuses: list[str] | None = None, device_id: str | None = None,
               method: str | None = None, text: str | None = None, limit: int = 500) -> list[dict[str, Any]]:
        sql = ("SELECT e.*, COALESCE(d.display_name, d.current_mac) AS device_name FROM events e "
               "LEFT JOIN devices d ON d.device_id=e.device_id WHERE 1=1")
        p: list[Any] = []
        if since is not None:
            sql += " AND e.first_seen>=?"
            p.append(iso_from_epoch(since))
        if until is not None:
            sql += " AND e.first_seen<=?"
            p.append(iso_from_epoch(until))
        for col, vals in (("e.category", categories), ("e.severity", severities), ("e.status", statuses)):
            if vals:
                sql += f" AND {col} IN ({','.join('?' * len(vals))})"  # noqa: S608
                p += vals
        if device_id:
            sql += " AND e.device_id=?"
            p.append(device_id)
        if method:
            sql += " AND e.detection_method=?"
            p.append(method)
        if text:
            sql += " AND (LOWER(e.description) LIKE ? OR LOWER(COALESCE(e.source,'')) LIKE ? OR LOWER(COALESCE(e.target,'')) LIKE ?)"
            p += [f"%{text.lower()}%"] * 3
        sql += " ORDER BY e.first_seen DESC LIMIT ?"
        p.append(limit)
        return [dict(r) for r in self.db.query(sql, tuple(p))]

    def counts(self) -> dict[str, int]:
        out = {s.value: 0 for s in Severity}
        for r in self.db.query("SELECT severity, COUNT(*) c FROM events WHERE status IN ('NEW','ACKNOWLEDGED',"
                               "'INVESTIGATING') GROUP BY severity"):
            out[r["severity"]] = r["c"]
        out["open_total"] = sum(out[s.value] for s in Severity)
        return out
