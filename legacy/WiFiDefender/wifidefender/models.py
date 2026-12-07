"""Plain data objects shared by every module (no Scapy / Qt dependency)."""
from dataclasses import dataclass, field
from typing import List, Optional

SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
TCP_SYN, TCP_ACK = 0x02, 0x10


@dataclass
class DnsInfo:
    txid: int = 0
    is_response: bool = False
    qname: str = ""
    rcode: int = 0
    answers: List[str] = field(default_factory=list)
    malformed: bool = False


@dataclass
class PacketInfo:
    ts: float
    length: int
    proto: str = "OTHER"          # ARP | TCP | UDP | ICMP | OTHER
    eth_src: str = ""
    eth_dst: str = ""
    ip_src: str = ""
    ip_dst: str = ""
    sport: int = 0
    dport: int = 0
    tcp_flags: int = 0
    arp_op: int = 0               # 1 = request, 2 = reply
    arp_psrc: str = ""
    arp_hwsrc: str = ""
    arp_pdst: str = ""
    dns: Optional[DnsInfo] = None

    @property
    def src(self) -> str:
        return self.ip_src or self.arp_psrc or self.eth_src


@dataclass
class Alert:
    ts: float
    type: str
    severity: str
    source: str
    target: str
    message: str
