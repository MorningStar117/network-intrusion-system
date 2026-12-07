"""Vendor lookup from a USER-SUPPLIED OUI list (IEEE oui.csv or Wireshark 'manuf').

No manufacturer data is bundled: names are never invented. Without a list, vendor is 'not available'.
A vendor name is an estimate from the first 3 bytes of a MAC, not proof of what a device is.
"""

from __future__ import annotations

import csv
import re
from pathlib import Path


def normalize_mac(mac: str | None) -> str | None:
    if not mac:
        return None
    m = mac.strip().lower().replace("-", ":")
    return m if re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", m) else None


def is_multicast(mac: str) -> bool:
    return bool(int(mac[:2], 16) & 1)


def is_locally_administered(mac: str) -> bool:
    """True for randomised/private addresses (the 'locally administered' bit)."""
    return bool(int(mac[:2], 16) & 2)


class OuiTable:
    def __init__(self) -> None:
        self._map: dict[str, str] = {}

    def __len__(self) -> int:
        return len(self._map)

    @classmethod
    def load(cls, path: str | Path) -> OuiTable:
        t = cls()
        p = Path(path)
        text = p.read_text(encoding="utf-8", errors="replace")
        if p.suffix.lower() == ".csv":
            for row in csv.reader(text.splitlines()):
                if len(row) >= 3 and re.fullmatch(r"[0-9A-Fa-f]{6}", row[1].strip()):
                    t._map[row[1].strip().lower()] = row[2].strip()
        else:
            for line in text.splitlines():
                if line.startswith("#") or not line.strip():
                    continue
                parts = line.split("\t")
                if len(parts) >= 2 and re.fullmatch(r"([0-9A-Fa-f]{2}:){2}[0-9A-Fa-f]{2}", parts[0]):
                    t._map[parts[0].replace(":", "").lower()] = (parts[2] if len(parts) > 2 else parts[1]).strip()
        return t

    def lookup(self, mac: str | None) -> str | None:
        n = normalize_mac(mac)
        if not n or is_locally_administered(n):
            return None            # randomised addresses carry no manufacturer information
        return self._map.get(n[:8].replace(":", ""))
