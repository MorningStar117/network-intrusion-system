"""Turns packets into device observations (passive, Tier 1). Source is always labelled."""

from __future__ import annotations

from collections.abc import Callable

from ..capture.network_info import in_networks
from ..capture.packet_normalizer import PacketRecord
from .inventory_service import InventoryService
from .oui import normalize_mac


class ObservationService:
    def __init__(self, inventory: InventoryService,
                 local_networks: Callable[[], list[str]],
                 gateway_ip: Callable[[], str]) -> None:
        self.inv, self._nets, self._gw = inventory, local_networks, gateway_ip
        self._gw_mac: str | None = None
        self.observed = 0

    def _local(self, ip: str | None) -> bool:
        return bool(ip) and in_networks(ip, self._nets())  # type: ignore[arg-type]

    def on_packet(self, rec: PacketRecord) -> None:
        if rec.proto == "ARP":
            if rec.arp_psrc and rec.arp_psrc != "0.0.0.0" and self._local(rec.arp_psrc):
                if rec.arp_psrc == self._gw():
                    self._gw_mac = normalize_mac(rec.arp_hwsrc)
                if self.inv.observe("ARP", mac=rec.arp_hwsrc, ip=rec.arp_psrc, ts=rec.ts):
                    self.observed += 1
            return
        if rec.dhcp and rec.dhcp.client_mac:
            ip = rec.dhcp.requested_ip if self._local(rec.dhcp.requested_ip) else None
            self.inv.observe("DHCP", mac=rec.dhcp.client_mac, ip=ip, hostname=rec.dhcp.hostname, ts=rec.ts)
        if rec.ip_src and rec.eth_src and self._local(rec.ip_src):
            mac = normalize_mac(rec.eth_src)
            # A frame from the router can carry a routed packet from another subnet: never pair
            # the router's MAC with an IP that is not the router's own.
            if mac and mac == self._gw_mac and rec.ip_src != self._gw():
                return
            if self.inv.observe("PACKET", mac=rec.eth_src, ip=rec.ip_src,
                                hostname=rec.device_hostname, ts=rec.ts):
                self.observed += 1
