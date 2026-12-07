"""Device inventory and identity resolution (plan 6, SRS 4.2).

Rules enforced here:
* Devices have an internal UUID; IP/MAC are mutable observations, never the identity itself.
* Match order: controller client id, then MAC. Hostname/IP/vendor NEVER merge devices.
* A new device with a hostname already used by a different-MAC device is flagged needs_review,
  not merged and never silently trusted.
* Writes are throttled (change or write_interval) so packet floods cannot flood the database.
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from ..storage.database import Database, iso_from_epoch
from ..trust.matching_policy import MatchingPolicy
from .oui import OuiTable, is_locally_administered, is_multicast, normalize_mac

log = logging.getLogger(__name__)
BROADCAST = "ff:ff:ff:ff:ff:ff"


@dataclass
class _Seen:
    device_id: str
    ip: str | None
    hostname: str | None
    written: float


def suggest_display_name(device: dict[str, Any], gateway_ip: str | None = None) -> str:
    """Return the best human-readable name for a device from real observed evidence."""
    name = (device.get("display_name") or "").strip()
    if name:
        return name
    hostname = (device.get("current_hostname") or "").strip()
    if hostname:
        return hostname
    ip = (device.get("current_ip") or "").strip()
    mac = (device.get("current_mac") or "").strip()
    vendor = (device.get("vendor_estimate") or "").strip()
    if gateway_ip and ip == gateway_ip:
        return f"Router / Gateway ({ip})"
    suffix = ip or (mac[-5:] if len(mac) >= 5 else mac)
    if vendor:
        return f"{vendor} ({suffix})" if suffix else vendor
    if mac and is_locally_administered(mac):
        return f"Private-MAC device ({suffix})" if suffix else "Private-MAC device"
    if ip:
        return f"Device {ip}"
    if mac:
        return f"Device ({mac[-5:]})"
    return "Unknown device"


class InventoryService:
    def __init__(self, db: Database, oui: OuiTable | None = None,
                 clock: Callable[[], float] = time.time, recent_window: float = 300.0,
                 write_interval: float = 60.0, controller_stale: float = 180.0,
                 policy: MatchingPolicy | None = None) -> None:
        self.db, self.oui, self.clock = db, oui or OuiTable(), clock
        self.recent_window, self.write_interval = recent_window, write_interval
        self.controller_stale = controller_stale
        self.policy = policy or MatchingPolicy()
        self.self_macs: set[str] = set()
        self.on_new_device: Callable[[dict[str, Any], str, float], object] | None = None
        self._cache: dict[str, _Seen] = {}
        self._lock = threading.RLock()

    # ---- lookups -------------------------------------------------------
    def _find(self, mac: str | None, controller_id: str | None) -> str | None:
        if controller_id:
            r = self.db.query("SELECT device_id FROM device_identifiers WHERE identifier_type="
                              "'CONTROLLER_ID' AND identifier_value=? LIMIT 1", (controller_id,))
            if r:
                return str(r[0]["device_id"])
        if mac:
            if is_locally_administered(mac) and not self.policy.allow_randomized_mac_match:
                return None
            r = self.db.query("SELECT device_id FROM device_identifiers WHERE identifier_type="
                              "'MAC' AND identifier_value=? LIMIT 1", (mac,))
            if r:
                return str(r[0]["device_id"])
        return None

    def get_device(self, device_id: str) -> dict[str, Any] | None:
        r = self.db.query("SELECT * FROM devices WHERE device_id=?", (device_id,))
        return dict(r[0]) if r else None

    def find_device(self, mac: str | None = None, ip: str | None = None) -> str | None:
        """Best-effort link from an event's MAC/IP hints to a device (MAC first)."""
        if mac:
            r = self.db.query("SELECT device_id FROM devices WHERE current_mac=? LIMIT 1", (mac.lower(),))
            if r:
                return str(r[0]["device_id"])
        if ip:
            r = self.db.query("SELECT device_id FROM devices WHERE current_ip=? ORDER BY last_seen DESC "
                              "LIMIT 1", (ip,))
            if r:
                return str(r[0]["device_id"])
        return None

    # ---- observation ---------------------------------------------------
    def observe(self, source: str, *, mac: str | None = None, ip: str | None = None,
                hostname: str | None = None, controller_id: str | None = None,
                ts: float | None = None, connected: bool | None = None) -> tuple[str, bool] | None:
        """Record that something was seen. Returns (device_id, created) or None if there is no
        usable identity (IP alone is never an identity)."""
        ts = self.clock() if ts is None else ts
        mac = normalize_mac(mac)
        if mac and (is_multicast(mac) or mac == "00:00:00:00:00:00"):
            mac = None
        if not mac and not controller_id:
            return None
        hostname = (hostname or "").strip() or None
        with self._lock:
            cached = self._cache.get(mac) if mac and not controller_id else None
            if cached and cached.ip == ip and cached.hostname == hostname \
                    and ts - cached.written < self.write_interval and connected is None \
                    and source != "CONTROLLER":
                return cached.device_id, False
            with self.db.transaction() as conn:
                found = self._find(mac, controller_id)
                created = found is None
                device_id: str = found if found is not None else self._create(
                    conn, source, mac, ip, hostname, controller_id, ts)
                self._update(conn, device_id, source, mac, ip, hostname, controller_id, ts,
                             connected, created)
            if mac:
                self._cache[mac] = _Seen(device_id, ip, hostname, ts)
        if created and self.on_new_device is not None:
            dev = self.get_device(device_id)
            if dev and dev["trust_status"] == "UNKNOWN":
                try:
                    self.on_new_device(dev, source, ts)
                except Exception:
                    log.exception("new-device callback failed")
        return device_id, created

    def _create(self, conn: Any, source: str, mac: str | None, ip: str | None,
                hostname: str | None, controller_id: str | None, ts: float) -> str:
        did, now = str(uuid.uuid4()), iso_from_epoch(ts)
        is_self = bool(mac and mac in self.self_macs)
        randomized = bool(mac and is_locally_administered(mac))
        confidence = "HIGH" if controller_id else ("LOW" if randomized or not mac else "MEDIUM")
        needs_review, notes = 0, None
        if hostname and mac:
            other = conn.execute(
                "SELECT device_id, current_mac FROM devices WHERE current_hostname=? "
                "AND current_mac IS NOT ? LIMIT 1", (hostname, mac)).fetchone()
            if other:
                needs_review = 1
                notes = (f"Review: hostname '{hostname}' is also used by a device with MAC "
                         f"{other['current_mac']}. They were NOT merged; check whether this is "
                         "the same device with a changed (e.g. private) Wi-Fi address.")
        if randomized and not notes:
            notes = "This MAC address is randomised/private, so it may change over time."
        trust = "TRUSTED" if is_self else "UNKNOWN"
        conn.execute(
            "INSERT INTO devices(device_id, display_name, vendor_estimate, identity_confidence, "
            "needs_review, trust_status, presence_state, notes, first_seen, last_seen, created_at, "
            "is_self) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (did, "This computer" if is_self else None, self.oui.lookup(mac), confidence,
             needs_review, trust, "UNKNOWN", notes, now, now, now, int(is_self)))
        if is_self:                      # policy trust, audited (monitoring host's own adapter)
            conn.execute(
                "INSERT INTO trust_history(device_id, previous_state, new_state, actor, "
                "decision_source, reason, event_time) VALUES (?,?,?,?,?,?,?)",
                (did, "UNKNOWN", "TRUSTED", "system", "POLICY",
                 "this computer's own adapter (monitoring host)", now))
        return did

    def _update(self, conn: Any, did: str, source: str, mac: str | None, ip: str | None,
                hostname: str | None, controller_id: str | None, ts: float,
                connected: bool | None, created: bool) -> None:
        now = iso_from_epoch(ts)
        prev = conn.execute("SELECT current_mac, current_ip, current_hostname FROM devices "
                            "WHERE device_id=?", (did,)).fetchone()
        sets, params = ["last_seen=?", "last_source=?"], [now, source]
        if mac:
            sets.append("current_mac=?")
            params.append(mac)
        if ip:
            sets.append("current_ip=?")
            params.append(ip)
        if hostname:
            sets.append("current_hostname=?")
            params.append(hostname)
        if controller_id:
            sets.append("controller_client_id=?")
            params.append(controller_id)
        if source == "CONTROLLER" and connected is not None:
            sets.append("presence_state=?")
            params.append("CONNECTED" if connected else "OFFLINE")
        elif source != "CONTROLLER":
            sets.append("presence_state=CASE WHEN presence_state='CONNECTED' AND last_source='CONTROLLER' "
                        "THEN 'CONNECTED' ELSE 'RECENTLY_SEEN' END")
        if hostname:
            sets.append("display_name=COALESCE(display_name, ?)")
            params.append(hostname)
        params.append(did)
        conn.execute(f"UPDATE devices SET {', '.join(sets)} WHERE device_id=?", params)  # noqa: S608
        for typ, val, conf in (("MAC", mac, "MEDIUM"), ("IPV4", ip if ip and ":" not in ip else None, "LOW"),
                               ("HOSTNAME", hostname, "LOW"),
                               ("CONTROLLER_ID", controller_id, "HIGH")):
            if val:
                conn.execute(
                    "INSERT INTO device_identifiers(device_id, identifier_type, identifier_value, source, "
                    "confidence, first_seen, last_seen) VALUES (?,?,?,?,?,?,?) ON CONFLICT(device_id, "
                    "identifier_type, identifier_value, source) DO UPDATE SET last_seen=excluded.last_seen",
                    (did, typ, val, source, conf, now, now))
        changed = created or (prev and ((mac and prev["current_mac"] != mac)
                                        or (ip and prev["current_ip"] != ip)
                                        or (hostname and prev["current_hostname"] != hostname)))
        if changed:
            conn.execute("INSERT INTO device_observations(device_id, observed_at, source, observed_ip, "
                         "observed_mac, hostname, controller_client_id) VALUES (?,?,?,?,?,?,?)",
                         (did, now, source, ip, mac, hostname, controller_id))

    # ---- housekeeping / queries ---------------------------------------
    def refresh_presence(self, now: float | None = None) -> None:
        now = self.clock() if now is None else now
        recent, stale = iso_from_epoch(now - self.recent_window), iso_from_epoch(now - self.controller_stale)
        with self.db.transaction() as conn:
            conn.execute("UPDATE devices SET presence_state='RECENTLY_SEEN' WHERE presence_state='CONNECTED' "
                         "AND last_source='CONTROLLER' AND last_seen < ?", (stale,))
            conn.execute("UPDATE devices SET presence_state='OFFLINE' WHERE presence_state="
                         "'RECENTLY_SEEN' AND last_seen < ?", (recent,))

    def list_devices(self, trust: str | None = None, presence: str | None = None,
                     text: str | None = None, needs_review: bool | None = None) -> list[dict[str, Any]]:
        sql: str = "SELECT * FROM devices WHERE 1=1"
        params: list[Any] = []
        if trust:
            sql += " AND trust_status=?"
            params.append(trust)
        if presence:
            sql += " AND presence_state=?"
            params.append(presence)
        if needs_review is not None:
            sql += " AND needs_review=?"
            params.append(int(needs_review))
        if text:
            like = f"%{text.lower()}%"
            sql += (" AND (LOWER(COALESCE(display_name,'')) LIKE ? OR LOWER(COALESCE(current_mac,'')) LIKE ? "
                    "OR COALESCE(current_ip,'') LIKE ? OR LOWER(COALESCE(current_hostname,'')) LIKE ?)")
            params += [like, like, like, like]
        sql += " ORDER BY last_seen DESC"
        return [dict(r) for r in self.db.query(sql, tuple(params))]

    def identifiers(self, device_id: str) -> list[dict[str, Any]]:
        return [dict(r) for r in self.db.query(
            "SELECT * FROM device_identifiers WHERE device_id=? ORDER BY last_seen DESC", (device_id,))]

    def observations(self, device_id: str, limit: int = 200) -> list[dict[str, Any]]:
        return [dict(r) for r in self.db.query(
            "SELECT * FROM device_observations WHERE device_id=? ORDER BY observation_id DESC LIMIT ?",
            (device_id, limit))]

    def counts(self) -> dict[str, int]:
        out = {"total": 0, "UNKNOWN": 0, "TRUSTED": 0, "UNTRUSTED": 0, "needs_review": 0, "blocked": 0}
        for r in self.db.query("SELECT trust_status, COUNT(*) c FROM devices GROUP BY trust_status"):
            out[r["trust_status"]] = r["c"]
            out["total"] += r["c"]
        out["needs_review"] = self.db.query("SELECT COUNT(*) FROM devices WHERE needs_review=1")[0][0]
        out["blocked"] = self.db.query("SELECT COUNT(*) FROM devices WHERE enforcement_status='BLOCKED'")[0][0]
        return out

    def set_name(self, device_id: str, name: str) -> None:
        self.db.execute("UPDATE devices SET display_name=? WHERE device_id=?", (name.strip() or None, device_id))

    def set_notes(self, device_id: str, notes: str) -> None:
        self.db.execute("UPDATE devices SET notes=? WHERE device_id=?", (notes.strip() or None, device_id))

    def record_resolved_hostname(self, device_id: str, hostname: str, source: str = "RDNS",
                                 ts: float | None = None) -> None:
        """Store a passively/locally resolved hostname without overwriting a user-set display_name."""
        clean = hostname.strip()
        if not clean:
            return
        now = iso_from_epoch(self.clock() if ts is None else ts)
        with self._lock, self.db.transaction() as conn:
            conn.execute(
                "UPDATE devices SET current_hostname=COALESCE(current_hostname, ?), "
                "display_name=COALESCE(display_name, ?) WHERE device_id=?",
                (clean, clean, device_id),
            )
            conn.execute(
                "INSERT INTO device_identifiers(device_id, identifier_type, identifier_value, source, "
                "confidence, first_seen, last_seen) VALUES (?,?,?,?,?,?,?) ON CONFLICT(device_id, "
                "identifier_type, identifier_value, source) DO UPDATE SET last_seen=excluded.last_seen",
                (device_id, "HOSTNAME", clean, source, "LOW", now, now),
            )
