"""CSV export with a stable schema and spreadsheet-injection-safe cells (SRS FR-077/103).

Exports contain metadata only: never packet payloads or router credentials.
"""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any

from ..storage.database import Database

EVENT_COLUMNS = ["event_id", "first_seen_utc", "last_seen_utc", "occurrences", "category", "rule_id",
                 "detection_method", "severity", "status", "device", "source", "target", "description",
                 "recommended_step", "limitations", "score", "notes"]
DEVICE_COLUMNS = ["device_id", "display_name", "trust_status", "enforcement_status", "presence_state",
                  "current_mac", "current_ip", "current_hostname", "vendor_estimate", "identity_confidence",
                  "needs_review", "first_seen_utc", "last_seen_utc", "last_source", "notes"]
ACTION_COLUMNS = ["action_id", "device_id", "action", "requested_by", "requested_at_utc", "controller_id",
                  "latest_status", "latest_status_at_utc", "details"]
_DANGEROUS = ("=", "+", "-", "@", "\t", "\r")


def safe_cell(value: Any) -> Any:
    """Neutralise spreadsheet formulas (CSV injection) in text cells."""
    if isinstance(value, str) and value.startswith(_DANGEROUS):
        return "'" + value
    return value


def _write(path: Path, columns: list[str], rows: list[dict[str, Any]]) -> int:
    with path.open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(columns)
        for r in rows:
            w.writerow([safe_cell(r.get(c)) for c in columns])
    return len(rows)


def export_events(events: list[dict[str, Any]], path: Path) -> int:
    rows = [{**e, "first_seen_utc": e["first_seen"], "last_seen_utc": e["last_seen"],
             "device": e.get("device_name"), "notes": e.get("admin_notes")} for e in events]
    return _write(path, EVENT_COLUMNS, rows)


def export_devices(devices: list[dict[str, Any]], path: Path) -> int:
    rows = [{**d, "first_seen_utc": d["first_seen"], "last_seen_utc": d["last_seen"]} for d in devices]
    return _write(path, DEVICE_COLUMNS, rows)


def export_actions(db: Database, path: Path) -> int:
    rows = [dict(r) for r in db.query(
        "SELECT a.action_id, a.device_id, a.action, a.requested_by, a.requested_at AS requested_at_utc, "
        "a.controller_id, (SELECT status FROM network_action_status_log l WHERE l.action_id=a.action_id "
        "ORDER BY log_id DESC LIMIT 1) AS latest_status, (SELECT recorded_at FROM network_action_status_log l "
        "WHERE l.action_id=a.action_id ORDER BY log_id DESC LIMIT 1) AS latest_status_at_utc, "
        "(SELECT details FROM network_action_status_log l WHERE l.action_id=a.action_id "
        "ORDER BY log_id DESC LIMIT 1) AS details FROM network_actions a ORDER BY a.requested_at DESC")]
    return _write(path, ACTION_COLUMNS, rows)
