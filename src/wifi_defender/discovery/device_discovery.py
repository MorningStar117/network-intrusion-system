"""Active ARP sweep of the local subnet (Tier 1, router-agnostic). Opt-in and rate-limited.

Safety: only private (RFC 1918) networks, at most MAX_HOSTS addresses, batches with a delay, can be
cancelled, and is disabled unless the owner enables it in Settings. Results are labelled ARP_SWEEP.
"""

from __future__ import annotations

import ipaddress
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from .inventory_service import InventoryService

MAX_HOSTS = 1024


class SweepRefused(ValueError):
    pass


@dataclass
class SweepResult:
    probed: int
    replies: int
    cancelled: bool = False


def _scapy_sender(ips: list[str], iface: str | None, timeout: float) -> list[tuple[str, str]]:
    from scapy.all import ARP, Ether, srp  # type: ignore[attr-defined]
    ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ips), iface=iface or None,
                 timeout=timeout, verbose=0)
    return [(rcv.psrc, rcv.hwsrc) for _, rcv in ans]


class ArpSweeper:
    def __init__(self, inventory: InventoryService,
                 sender: Callable[[list[str], str | None, float], list[tuple[str, str]]] = _scapy_sender,
                 batch: int = 64, delay: float = 0.25, timeout: float = 1.5) -> None:
        self.inv, self.sender, self.batch, self.delay, self.timeout = inventory, sender, batch, delay, timeout

    @staticmethod
    def hosts(cidr: str) -> list[str]:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError as exc:
            raise SweepRefused(f"invalid network '{cidr}'") from exc
        if net.version != 4 or not net.is_private:
            raise SweepRefused("active scanning is limited to private IPv4 networks (your own LAN)")
        if net.num_addresses - 2 > MAX_HOSTS:
            raise SweepRefused(f"network too large to scan (limit {MAX_HOSTS} addresses)")
        return [str(h) for h in net.hosts()]

    def sweep(self, cidr: str, iface: str | None = None,
              cancel: threading.Event | None = None) -> SweepResult:
        hosts, replies = self.hosts(cidr), 0
        probed = 0
        for i in range(0, len(hosts), self.batch):
            if cancel is not None and cancel.is_set():
                return SweepResult(probed, replies, True)
            chunk = hosts[i:i + self.batch]
            for ip, mac in self.sender(chunk, iface, self.timeout):
                if self.inv.observe("ARP_SWEEP", mac=mac, ip=ip):
                    replies += 1
            probed += len(chunk)
            time.sleep(self.delay)
        return SweepResult(probed, replies)
