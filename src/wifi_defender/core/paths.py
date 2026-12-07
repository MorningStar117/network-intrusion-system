"""Where the application keeps its data. No secrets are ever stored here in plain text."""

from __future__ import annotations

import os
from pathlib import Path

ENV_HOME = "WIFI_DEFENDER_HOME"


def app_data_dir() -> Path:
    """Return (and create) the per-user data directory.

    Order: $WIFI_DEFENDER_HOME (tests/portable use) -> %APPDATA%\\WiFiDefender on Windows
    -> ~/.local/share/WiFiDefender elsewhere (development only; the product targets Windows).
    """
    override = os.environ.get(ENV_HOME)
    if override:
        base = Path(override)
    elif os.environ.get("APPDATA"):
        base = Path(os.environ["APPDATA"]) / "WiFiDefender"
    else:
        base = Path.home() / ".local" / "share" / "WiFiDefender"
    base.mkdir(parents=True, exist_ok=True)
    return base


def database_path() -> Path:
    return app_data_dir() / "wifi_defender.db"


def settings_path() -> Path:
    return app_data_dir() / "settings.json"


def log_dir() -> Path:
    path = app_data_dir() / "logs"
    path.mkdir(parents=True, exist_ok=True)
    return path
