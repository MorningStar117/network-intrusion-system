"""Detect Npcap (the Windows capture driver). Heuristic: looks for its library files.

Verified only against documented install locations; confirm on a real Windows machine (Phase 2
exit criterion). Npcap is a separate prerequisite and is not redistributed by this project.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Callable
from dataclasses import dataclass

NPCAP_URL = "https://npcap.com"


@dataclass(frozen=True)
class NpcapStatus:
    applicable: bool          # False on non-Windows (development) systems
    installed: bool | None    # None when not applicable
    detail: str
    guidance: str = ""


def check_npcap(platform: str | None = None,
                file_exists: Callable[[str], bool] = os.path.exists,
                system_root: str | None = None) -> NpcapStatus:
    platform = platform or sys.platform
    if not platform.startswith("win"):
        return NpcapStatus(False, None, "Npcap is Windows-only; this is a non-Windows development "
                           "environment, so capture cannot be verified here.")
    root = system_root or os.environ.get("SystemRoot", r"C:\Windows")
    candidates = [rf"{root}\System32\Npcap\wpcap.dll", rf"{root}\System32\wpcap.dll"]
    for path in candidates:
        if file_exists(path):
            return NpcapStatus(True, True, f"Npcap library found at {path}")
    return NpcapStatus(
        True, False, "Npcap was not found.",
        f"Install Npcap from {NPCAP_URL} (accept its licence terms), then restart Wi-Fi Defender. "
        "Npcap is a separate prerequisite and is not bundled with this application.")
