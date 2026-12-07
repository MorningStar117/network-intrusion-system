"""Trust decisions with a full audit trail (FR-020..029). All changes are atomic and append-only."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from typing import Any

from ..core.exceptions import WifiDefenderError
from ..storage.database import Database, iso_from_epoch
from .trust_models import TrustStatus


class TrustError(WifiDefenderError):
    pass


class TrustService:
    def __init__(self, db: Database, clock: Callable[[], float] = time.time) -> None:
        self.db, self.clock = db, clock

    def _evidence(self, device_id: str) -> dict[str, Any]:
        d = self.db.query("SELECT * FROM devices WHERE device_id=?", (device_id,))
        ids = self.db.query("SELECT identifier_type, identifier_value, source, confidence "
                            "FROM device_identifiers WHERE device_id=?", (device_id,))
        return {"device": dict(d[0]) if d else None, "identifiers": [dict(i) for i in ids]}

    def set_trust(self, device_id: str, new: TrustStatus, actor: str, reason: str = "",
                  source: str = "ADMIN") -> bool:
        """Change trust. Returns False if nothing changed. Records who, when, why and the
        identity evidence the decision was based on."""
        if not actor.strip():
            raise TrustError("an actor (administrator/operator name) is required")
        with self.db.transaction() as conn:
            row = conn.execute("SELECT trust_status FROM devices WHERE device_id=?",
                               (device_id,)).fetchone()
            if row is None:
                raise TrustError(f"unknown device {device_id}")
            prev = row["trust_status"]
            if prev == new.value:
                return False
            evidence = json.dumps(self._evidence(device_id), default=str)
            conn.execute(
                "INSERT INTO trust_history(device_id, previous_state, new_state, actor, "
                "decision_source, reason, identity_evidence_json, event_time) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (device_id, prev, new.value, actor.strip(), source, reason or None, evidence,
                 iso_from_epoch(self.clock())))
            conn.execute("UPDATE devices SET trust_status=?, needs_review=0 WHERE device_id=?",
                         (new.value, device_id))
        return True

    def approve(self, device_id: str, actor: str, reason: str = "") -> bool:
        return self.set_trust(device_id, TrustStatus.TRUSTED, actor, reason)

    def mark_untrusted(self, device_id: str, actor: str, reason: str = "") -> bool:
        return self.set_trust(device_id, TrustStatus.UNTRUSTED, actor, reason)

    def revoke(self, device_id: str, actor: str, reason: str = "") -> bool:
        """Revoke trust: the device returns to UNKNOWN (policy), never stays trusted."""
        rows = self.db.query("SELECT trust_status FROM devices WHERE device_id=?", (device_id,))
        if not rows:
            raise TrustError(f"unknown device {device_id}")
        if rows[0]["trust_status"] != TrustStatus.TRUSTED.value:
            raise TrustError("only a Trusted device can have its trust revoked")
        return self.set_trust(device_id, TrustStatus.UNKNOWN, actor, reason or "trust revoked")

    def clear_review(self, device_id: str, actor: str, note: str = "") -> None:
        """Administrator reviewed an identity warning and keeps the current trust state."""
        if not actor.strip():
            raise TrustError("an actor is required")
        self.db.execute("UPDATE devices SET needs_review=0 WHERE device_id=?", (device_id,))

    def history(self, device_id: str) -> list[dict[str, Any]]:
        rows = self.db.query("SELECT trust_event_id, previous_state, new_state, actor, "
                             "decision_source, reason, event_time FROM trust_history "
                             "WHERE device_id=? ORDER BY trust_event_id DESC", (device_id,))
        return [dict(r) for r in rows]
