"""The eleven network features (SRS FR-056) and the per-device feature set. See docs/requirements/ML_FEATURES.md.

Conventions (identical in training and live scoring): window = 1 s; empty windows are skipped;
every share is divided by TOTAL packets in the window; byte count = captured frame lengths.
"""

from __future__ import annotations

from dataclasses import dataclass, field

FEATURE_SET_VERSION = "net-v1"
FEATURE_NAMES = ["packet_count", "byte_count", "mean_packet_size", "distinct_sources",
                 "distinct_destinations", "arp_share", "dns_share", "tcp_share", "udp_share",
                 "syn_share", "busiest_source_share"]
DEVICE_FEATURE_SET_VERSION = "dev-v1"
DEVICE_FEATURE_NAMES = ["packet_count", "byte_count", "mean_packet_size", "outbound_share",
                        "distinct_peers", "dns_share", "tcp_share", "udp_share"]


@dataclass
class NetworkWindow:
    sec: int
    packets: int = 0
    bytes: int = 0
    arp: int = 0
    dns: int = 0
    tcp: int = 0
    udp: int = 0
    icmp: int = 0
    syn: int = 0
    sources: set[str] = field(default_factory=set)
    destinations: set[str] = field(default_factory=set)
    top_source_packets: int = 0
    top_sources: list[tuple[str, int]] = field(default_factory=list)
    top_destinations: list[tuple[str, int]] = field(default_factory=list)


@dataclass
class DeviceWindow:
    mac: str
    packets: int = 0
    bytes: int = 0
    packets_in: int = 0
    packets_out: int = 0
    bytes_in: int = 0
    bytes_out: int = 0
    dns: int = 0
    tcp: int = 0
    udp: int = 0
    peers: set[str] = field(default_factory=set)


def extract_features(w: NetworkWindow) -> list[float] | None:
    """Eleven features, or None for an empty window."""
    n = w.packets
    if n <= 0:
        return None
    return [float(n), float(w.bytes), w.bytes / n, float(len(w.sources)), float(len(w.destinations)),
            w.arp / n, w.dns / n, w.tcp / n, w.udp / n, w.syn / n, w.top_source_packets / n]


def extract_device_features(d: DeviceWindow) -> list[float] | None:
    n = d.packets
    if n <= 0:
        return None
    return [float(n), float(d.bytes), d.bytes / n, d.packets_out / n, float(len(d.peers)),
            d.dns / n, d.tcp / n, d.udp / n]
