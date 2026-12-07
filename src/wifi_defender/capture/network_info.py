"""Local network facts: default gateway and local subnet. Best effort, never raises."""

from __future__ import annotations

import ipaddress
from functools import lru_cache


def default_gateway() -> str | None:
    try:
        from scapy.all import conf
        gw = conf.route.route("0.0.0.0")[2]
        return gw if gw and gw != "0.0.0.0" else None
    except Exception:
        return None


def is_private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def subnet_of(ip: str, prefix: int = 24) -> str | None:
    """Assume a /24 around the adapter address when the real netmask is not known."""
    try:
        return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
    except ValueError:
        return None


@lru_cache(maxsize=64)
def _parsed(networks: tuple[str, ...]) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    return tuple(ipaddress.ip_network(n, strict=False) for n in networks)


@lru_cache(maxsize=8192)
def _in(ip: str, networks: tuple[str, ...]) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in n for n in _parsed(networks))
    except ValueError:
        return False


def in_networks(ip: str, networks: list[str]) -> bool:
    """Is `ip` inside any of the CIDR `networks`? Results are cached (this runs for every packet)."""
    return _in(ip, tuple(networks))
