"""Retention cleanup (SRS 5.3). Open incidents are never deleted; the cleanup is logged."""

from __future__ import annotations

import logging

from ..core.config import Settings
from .database import Database, iso_from_epoch

log = logging.getLogger(__name__)


def cleanup(db: Database, settings: Settings, now: float) -> dict[str, int]:
    day = 86400.0
    ev_cut = iso_from_epoch(now - settings.retention_events_days * day)
    ob_cut = iso_from_epoch(now - settings.retention_observations_days * day)
    ac_cut = iso_from_epoch(now - settings.retention_activity_days * day)
    out = {}
    with db.transaction() as conn:
        out["events"] = conn.execute(
            "DELETE FROM events WHERE last_seen<? AND status IN ('RESOLVED','FALSE_POSITIVE')", (ev_cut,)).rowcount
        out["observations"] = conn.execute(
            "DELETE FROM device_observations WHERE observed_at<?", (ob_cut,)).rowcount
        out["activity"] = conn.execute(
            "DELETE FROM device_activity_windows WHERE window_start<?", (ac_cut,)).rowcount
    if any(out.values()):
        log.info("retention cleanup removed %s", out)
    return out
