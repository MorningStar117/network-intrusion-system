"""Deterministic synthetic traffic and labelled attack scenarios (in-process packet records only)."""

from __future__ import annotations

import random
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any

from ..capture.packet_normalizer import DnsRecord, PacketRecord

GW_IP, GW_MAC = "192.168.1.1", "3c:00:00:00:00:01"
ME_IP, ME_MAC = "192.168.1.20", "3c:00:00:00:00:20"
LAPTOP_IP, LAPTOP_MAC = "192.168.1.30", "3c:00:00:00:00:30"
PHONE_IP, PHONE_MAC = "192.168.1.31", "3c:00:00:00:00:31"
ATT_IP, ATT_MAC = "192.168.1.66", "de:ad:be:ef:00:66"
INTERNET = ["142.250.1.10", "151.101.1.5", "93.184.216.34", "104.16.0.1", "13.107.4.50"]
DOMAINS = ["example.com", "wikipedia.org", "github.com", "python.org", "nipa.ac.zm"]
BCAST = "ff:ff:ff:ff:ff:ff"


def _ip(ts: float, src: str, dst: str, esrc: str, edst: str, proto: str = "TCP", length: int = 600,
        flags: int = 0x10, sport: int = 443, dport: int = 50000, **kw: Any) -> PacketRecord:
    return PacketRecord(ts, length, esrc, edst, proto, ip_src=src, ip_dst=dst, sport=sport, dport=dport,
                        tcp_flags=flags if proto == "TCP" else None, **kw)


def _arp(ts: float, ip: str, mac: str, op: int = 2, dst: str = ME_IP, eth_dst: str = ME_MAC) -> PacketRecord:
    return PacketRecord(ts, 42, mac, eth_dst, "ARP", arp_op=op, arp_psrc=ip, arp_hwsrc=mac, arp_pdst=dst)


def normal_second(t: float, rng: random.Random, txid: int) -> list[PacketRecord]:
    out: list[PacketRecord] = []
    n = rng.randint(20, 55)
    for i in range(n):
        ts = t + rng.random() * 0.98
        ext = rng.choice(INTERNET)
        if rng.random() < 0.55:      # download: internet -> me, via the gateway's MAC
            out.append(_ip(ts, ext, ME_IP, GW_MAC, ME_MAC, "TCP", rng.randint(500, 1400), 0x10, 443, 50000 + i))
        elif rng.random() < 0.9:
            out.append(_ip(ts, ME_IP, ext, ME_MAC, GW_MAC, "TCP", rng.randint(60, 300),
                           0x02 if rng.random() < 0.03 else 0x10, 50000 + i, 443))
        else:
            out.append(_ip(ts, ext, ME_IP, GW_MAC, ME_MAC, "UDP", rng.randint(100, 900), sport=443, dport=51000))
    if rng.random() < 0.06:
        out.append(_arp(t + rng.random(), GW_IP, GW_MAC))
    if rng.random() < 0.06:
        out.append(_arp(t + rng.random(), LAPTOP_IP, LAPTOP_MAC, op=1, dst=GW_IP, eth_dst=BCAST))
    if rng.random() < 0.04:
        out.append(_arp(t + rng.random(), PHONE_IP, PHONE_MAC, op=1, dst=GW_IP, eth_dst=BCAST))
    if rng.random() < 0.12:
        d = rng.choice(DOMAINS)
        q = t + rng.random() * 0.5
        out.append(_ip(q, ME_IP, GW_IP, ME_MAC, GW_MAC, "UDP", 74, sport=50000, dport=53,
                       dns=DnsRecord(txid, False, 0, d, ())))
        out.append(_ip(q + 0.02, GW_IP, ME_IP, GW_MAC, ME_MAC, "UDP", 120, sport=53, dport=50000,
                       dns=DnsRecord(txid, True, 0, d, ("93.184.216.34",))))
    return sorted(out, key=lambda r: r.ts)


def normal_traffic(t0: float, seconds: int, seed: int = 1) -> Iterator[PacketRecord]:
    rng = random.Random(seed)
    for s in range(seconds):
        yield from normal_second(t0 + s, rng, (s * 7919) % 65535)


@dataclass(frozen=True)
class Attack:
    name: str
    expected_rules: frozenset[str]
    ml_visible: bool       # whether the traffic volume/shape should also stand out statistically


def arp_spoof(t: float) -> list[PacketRecord]:
    return [_arp(t + i * 0.4, GW_IP, ATT_MAC, 2, ME_IP, ME_MAC) for i in range(5)]


def dns_spoof(t: float) -> list[PacketRecord]:
    return [
        _ip(t, ME_IP, GW_IP, ME_MAC, GW_MAC, "UDP", 74, sport=50321, dport=53, dns=DnsRecord(4242, False, 0, "bank.example", ())),
        _ip(t + 0.020, GW_IP, ME_IP, GW_MAC, ME_MAC, "UDP", 120, sport=53, dport=50321,
            dns=DnsRecord(4242, True, 0, "bank.example", ("203.0.113.10",))),
        _ip(t + 0.012, ATT_IP, ME_IP, ATT_MAC, ME_MAC, "UDP", 120, sport=53, dport=50321,
            dns=DnsRecord(4242, True, 0, "bank.example", ("198.51.100.66",))),
    ]


def syn_flood(t: float, rate: int = 800) -> list[PacketRecord]:
    return [_ip(t + i / rate, ATT_IP, ME_IP, ATT_MAC, ME_MAC, "TCP", 60, 0x02, 40000 + i % 2000, 443) for i in range(rate)]


def icmp_flood(t: float, rate: int = 600) -> list[PacketRecord]:
    return [_ip(t + i / rate, ATT_IP, ME_IP, ATT_MAC, ME_MAC, "ICMP", 98) for i in range(rate)]


def udp_flood(t: float, rate: int = 4000) -> list[PacketRecord]:
    return [_ip(t + i / rate, ATT_IP, ME_IP, ATT_MAC, ME_MAC, "UDP", 1200, sport=9999, dport=9999) for i in range(rate)]


ATTACKS: dict[str, tuple[Attack, Callable[[float], list[PacketRecord]]]] = {
    "ARP spoofing (gateway)": (Attack("arp", frozenset({"ARP-001"}), False), arp_spoof),
    "DNS spoofing (race)": (Attack("dns", frozenset({"DNS-001"}), False), dns_spoof),
    "SYN flood": (Attack("syn", frozenset({"DOS-002"}), True), syn_flood),
    "ICMP flood": (Attack("icmp", frozenset({"DOS-003"}), True), icmp_flood),
    "UDP flood": (Attack("udp", frozenset({"DOS-001"}), True), udp_flood),
}
