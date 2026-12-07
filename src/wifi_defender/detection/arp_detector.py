"""ARP anomaly rules (plan 7.2, SRS 8.2). Findings are CANDIDATES, never proof of an attack.

ARP-001  an IP is announced by a different MAC than before (gateway = higher severity)
ARP-002  one MAC announces many IP addresses
ARP-003  ARP sender hardware address differs from the Ethernet source address
Legitimate causes (DHCP changes, router restart, failover, proxy ARP, VMs) are named in each alert.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

from ..capture.packet_normalizer import PacketRecord
from ..core.config import Settings
from .base import VISIBILITY, Detector
from .event_models import DetectionEvent, Severity

LEGIT = ("Can also be caused by a DHCP lease change, router restart/failover, proxy ARP or a "
         "virtual machine.")


@dataclass
class _Binding:
    mac: str
    first_seen: float
    last_seen: float
    conflicts: deque[float] = field(default_factory=deque)


class ArpDetector(Detector):
    name = "arp"

    def __init__(self, settings: Settings, ttl: float = 3600.0, corroboration_count: int = 3,
                 corroboration_window: float = 60.0) -> None:
        super().__init__(settings)
        self.ttl, self.n_corr, self.win = ttl, corroboration_count, corroboration_window
        self._table: dict[str, _Binding] = {}
        self._mac_ips: dict[str, dict[str, float]] = {}
        self._last_expire = 0.0

    def _expire(self, now: float) -> None:
        if now - self._last_expire < 60:
            return
        self._last_expire = now
        for ip in [i for i, b in self._table.items() if now - b.last_seen > self.ttl]:
            del self._table[ip]
        for mac in list(self._mac_ips):
            self._mac_ips[mac] = {i: t for i, t in self._mac_ips[mac].items() if now - t <= self.ttl}
            if not self._mac_ips[mac]:
                del self._mac_ips[mac]

    def process(self, rec: PacketRecord) -> list[DetectionEvent]:
        if rec.proto != "ARP" or not rec.arp_psrc or not rec.arp_hwsrc \
                or rec.arp_psrc == "0.0.0.0":
            return []
        ip, mac, ts = rec.arp_psrc, rec.arp_hwsrc.lower(), rec.ts
        gw = self.settings.gateway_ip
        trusted = {m.lower() for m in self.settings.trusted_macs}
        self._expire(ts)
        events: list[DetectionEvent] = []

        b = self._table.get(ip)
        if b is None:
            self._table[ip] = _Binding(mac, ts, ts)
        elif b.mac != mac:
            old = b.mac
            b.conflicts.append(ts)
            while b.conflicts and ts - b.conflicts[0] > self.win:
                b.conflicts.popleft()
            corroborated = len(b.conflicts) >= self.n_corr
            is_gw = bool(gw) and ip == gw
            if not (mac in trusted and not is_gw):
                if is_gw and corroborated:
                    sev = Severity.CRITICAL
                elif is_gw:
                    sev = Severity.HIGH
                elif corroborated:
                    sev = Severity.MEDIUM
                else:
                    sev = Severity.LOW
                who = "the gateway (router)" if is_gw else f"address {ip}"
                events.append(DetectionEvent(
                    "ARP", "ARP-001", "RULE", sev,
                    f"Possible ARP spoofing: {who} was announced by a different device "
                    f"({mac}) than before ({old}). "
                    + ("It changed repeatedly in a short time, which strengthens the concern. "
                       if corroborated else "This is a single change and may be harmless. ")
                    + LEGIT,
                    ts, f"arp:conflict:{ip}", source=mac, target=ip, source_mac=mac,
                    source_ip=ip,
                    evidence={"ip": ip, "previous_mac": old, "new_mac": mac,
                              "binding_first_seen": b.first_seen, "binding_last_seen": b.last_seen,
                              "changes_in_window": len(b.conflicts), "window_s": self.win,
                              "is_gateway": is_gw, "corroborated": corroborated},
                    recommended_step=("Check whether the router or a device was recently "
                                      "restarted or changed. If this repeats, avoid sensitive "
                                      "activity on this network and tell the network administrator."),
                    limitations=VISIBILITY, score=float(len(b.conflicts))))
            b.mac = mac
        b = self._table[ip]
        b.last_seen = ts

        ips = self._mac_ips.setdefault(mac, {})
        ips[ip] = ts
        gw_mac = self._table[gw].mac if gw and gw in self._table else None
        if len(ips) > self.settings.arp_max_ips_per_mac and mac not in trusted and mac != gw_mac:
            events.append(DetectionEvent(
                "ARP", "ARP-002", "RULE", Severity.LOW,
                f"One device ({mac}) is announcing {len(ips)} different IP addresses, more than "
                f"the limit of {self.settings.arp_max_ips_per_mac}. This can be a router, "
                "VM host or proxy, or a sign of spoofing.",
                ts, f"arp:multi:{mac}", source=mac, source_mac=mac,
                evidence={"mac": mac, "ips": sorted(ips), "limit": self.settings.arp_max_ips_per_mac},
                recommended_step="If this device is not a router or VM host, investigate it.",
                limitations=VISIBILITY, score=float(len(ips))))

        if rec.eth_src and rec.eth_src.lower() != mac and mac not in trusted:
            events.append(DetectionEvent(
                "ARP", "ARP-003", "RULE", Severity.LOW,
                f"An ARP message claims hardware address {mac} but was sent from "
                f"{rec.eth_src.lower()}. Some bridges and virtual machines do this normally.",
                ts, f"arp:ethmismatch:{rec.eth_src.lower()}:{mac}", source=rec.eth_src.lower(),
                source_mac=rec.eth_src.lower(),
                evidence={"arp_sender_mac": mac, "ethernet_source": rec.eth_src.lower(), "ip": ip},
                limitations=VISIBILITY))
        return events
