"""1-second traffic windows, network-wide and per device (SRS FR-030..036).

Direction/attribution uses link- and IP-layer fields only: a device is credited with 'out' when it is
the Ethernet source of a frame with a local source IP (or an ARP sender), and 'in' when it is the
Ethernet destination of a frame addressed to a local IP. Everything is packet-observed, host-visible
data (source label PACKET); it is never mixed with router counters.
"""

from __future__ import annotations

import threading
from collections import Counter, deque
from collections.abc import Callable

from ..capture.network_info import in_networks
from ..capture.packet_normalizer import PacketRecord
from ..discovery.oui import is_multicast, normalize_mac
from .feature_extraction import DeviceWindow, NetworkWindow


class WindowAggregator:
    def __init__(self, local_networks: Callable[[], list[str]],
                 on_network: Callable[[NetworkWindow], None] | None = None,
                 on_devices: Callable[[int, dict[str, DeviceWindow]], None] | None = None,
                 history: int = 600) -> None:
        self._nets = local_networks
        self.on_network, self.on_devices = on_network, on_devices
        self._lock = threading.Lock()
        self._sec: int | None = None
        self._net = NetworkWindow(0)
        self._per_src: Counter[str] = Counter()
        self._per_dst: Counter[str] = Counter()
        self._dev: dict[str, DeviceWindow] = {}
        self._history: deque[NetworkWindow] = deque(maxlen=history)

    def recent(self, n: int = 120) -> list[NetworkWindow]:
        with self._lock:
            return list(self._history)[-n:]

    def _local(self, ip: str | None) -> bool:
        return bool(ip) and in_networks(ip, self._nets())  # type: ignore[arg-type]

    def _close(self) -> tuple[NetworkWindow, dict[str, DeviceWindow]] | None:
        if self._sec is None or self._net.packets == 0:
            return None
        w, devs = self._net, self._dev
        w.top_source_packets = max(self._per_src.values()) if self._per_src else 0
        w.top_sources = self._per_src.most_common(5)
        w.top_destinations = self._per_dst.most_common(5)
        self._history.append(w)
        return w, devs

    def _reset(self, sec: int | None) -> None:
        self._sec = sec
        self._net = NetworkWindow(sec or 0)
        self._per_src = Counter()
        self._per_dst = Counter()
        self._dev = {}

    def _deliver(self, closed: tuple[NetworkWindow, dict[str, DeviceWindow]] | None) -> None:
        if closed is None:
            return
        w, devs = closed
        if self.on_network:
            self.on_network(w)
        if self.on_devices and devs:
            self.on_devices(w.sec, devs)

    def on_packet(self, rec: PacketRecord) -> None:
        sec = int(rec.ts)
        closed = None
        with self._lock:
            if self._sec is None:
                self._reset(sec)
            elif sec > self._sec:
                closed = self._close()
                self._reset(sec)
            w = self._net                        # late packets (sec < current) join the current window
            w.packets += 1
            w.bytes += rec.length
            src = rec.ip_src or rec.arp_psrc
            dst = rec.ip_dst or rec.arp_pdst
            if src:
                w.sources.add(src)
                self._per_src[src] += 1
            if dst:
                w.destinations.add(dst)
                self._per_dst[dst] += 1
            if rec.proto == "ARP":
                w.arp += 1
            elif rec.proto == "TCP":
                w.tcp += 1
                w.syn += rec.is_syn
            elif rec.proto == "UDP":
                w.udp += 1
            elif rec.proto == "ICMP":
                w.icmp += 1
            if rec.dns is not None:
                w.dns += 1
            self._attribute(rec)
        self._deliver(closed)

    def _attribute(self, rec: PacketRecord) -> None:
        src_mac, dst_mac = normalize_mac(rec.eth_src), normalize_mac(rec.eth_dst)
        sender_ip = rec.ip_src or rec.arp_psrc
        peer_of_src, peer_of_dst = rec.ip_dst or rec.arp_pdst, rec.ip_src or rec.arp_psrc
        if src_mac and not is_multicast(src_mac) and self._local(sender_ip):
            d = self._dev.setdefault(src_mac, DeviceWindow(src_mac))
            d.packets += 1
            d.packets_out += 1
            d.bytes += rec.length
            d.bytes_out += rec.length
            self._proto(d, rec)
            if peer_of_src:
                d.peers.add(peer_of_src)
        if dst_mac and not is_multicast(dst_mac) and rec.ip_dst and self._local(rec.ip_dst):
            d = self._dev.setdefault(dst_mac, DeviceWindow(dst_mac))
            d.packets += 1
            d.packets_in += 1
            d.bytes += rec.length
            d.bytes_in += rec.length
            self._proto(d, rec)
            if peer_of_dst:
                d.peers.add(peer_of_dst)

    @staticmethod
    def _proto(d: DeviceWindow, rec: PacketRecord) -> None:
        d.tcp += rec.proto == "TCP"
        d.udp += rec.proto == "UDP"
        d.dns += rec.dns is not None

    def flush(self, now: float) -> None:
        """Close the open window once the clock has moved past it (idle networks)."""
        closed = None
        with self._lock:
            if self._sec is not None and int(now) > self._sec + 1:
                closed = self._close()
                self._reset(None)
        self._deliver(closed)
