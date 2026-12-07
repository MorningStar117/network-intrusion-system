"""Which events deserve a pop-up. New-device alerts always do; others by minimum severity."""

from __future__ import annotations

from ..core.config import Settings
from ..detection.event_models import Severity


def should_notify(severity: str, category: str, settings: Settings) -> bool:
    if not settings.tray_notifications:
        return False
    if category == "NEW_DEVICE":
        return True
    return Severity(severity).rank >= Severity(settings.notify_min_severity).rank
