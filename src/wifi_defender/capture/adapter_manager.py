"""Enumerate network adapters usable for capture."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from ..core.exceptions import WifiDefenderError

_WIRELESS_HINT = re.compile(r"wi-?fi|wireless|wlan|802\.11", re.IGNORECASE)


class CaptureError(WifiDefenderError):
    """Capture could not be enumerated, started or has failed."""


@dataclass(frozen=True)
class AdapterInfo:
    name: str                 # identifier passed to the capture engine
    description: str
    ipv4: str
    mac: str
    is_loopback: bool
    wireless_hint: bool       # a NAME-BASED GUESS only; the driver is not queried

    @property
    def label(self) -> str:
        extra = f" ({self.ipv4})" if self.ipv4 else ""
        return f"{self.description or self.name}{extra}"


def _scapy_adapters() -> list[AdapterInfo]:
    from scapy.arch import conf
    from scapy.interfaces import get_working_ifaces

    conf.ifaces.reload()
    out: list[AdapterInfo] = []
    for i in get_working_ifaces():
        name = str(i.name)
        desc = str(getattr(i, "description", "") or name)
        ip = str(getattr(i, "ip", "") or "")
        out.append(AdapterInfo(
            name=name, description=desc, ipv4=ip, mac=str(getattr(i, "mac", "") or ""),
            is_loopback=ip.startswith("127.") or name.lower() in ("lo", "loopback"),
            wireless_hint=bool(_WIRELESS_HINT.search(f"{name} {desc}"))))
    return out


def list_adapters(provider: Callable[[], list[AdapterInfo]] | None = None) -> list[AdapterInfo]:
    """Return adapters, non-loopback first. Raises CaptureError if enumeration itself fails."""
    try:
        adapters = (provider or _scapy_adapters)()
    except Exception as exc:  # scapy/Npcap errors are varied; surface them with context
        raise CaptureError(f"could not list network adapters: {exc}") from exc
    return sorted(adapters, key=lambda a: (a.is_loopback, not a.wireless_hint, a.description))
