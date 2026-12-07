"""Convert Scapy packets into small typed, payload-free records (plan 5.1 item 3).

Only metadata is kept: addresses, ports, flags, lengths and DNS names/answers. Raw Scapy objects
and packet payloads never leave this module. Scapy is imported lazily so the rest of the application
(and most tests) run without it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

MAX_DNS_ANSWERS = 16
MAX_NAME_LEN = 255
TCP_SYN, TCP_ACK = 0x02, 0x10


@dataclass(frozen=True, slots=True)
class DnsRecord:
    txid: int | None
    is_response: bool
    rcode: int
    qname: str
    answers: tuple[str, ...]
    malformed: bool = False


@dataclass(frozen=True, slots=True)
class DhcpRecord:
    client_mac: str | None
    hostname: str | None
    requested_ip: str | None
    msg_type: int | None          # 1 discover, 3 request, 5 ack ...


@dataclass(frozen=True, slots=True)
class PacketRecord:
    ts: float                       # capture time, seconds since epoch (UTC based)
    length: int                     # frame length in bytes (link layer included)
    eth_src: str | None
    eth_dst: str | None
    proto: str                      # "ARP", "TCP", "UDP", "ICMP" or "OTHER" (other IPv4 protocol)
    ip_src: str | None = None
    ip_dst: str | None = None
    sport: int | None = None
    dport: int | None = None
    tcp_flags: int | None = None
    arp_op: int | None = None       # 1 = who-has (request), 2 = is-at (reply)
    arp_psrc: str | None = None
    arp_hwsrc: str | None = None
    arp_pdst: str | None = None
    dns: DnsRecord | None = None
    dhcp: DhcpRecord | None = None
    device_hostname: str | None = None

    @property
    def is_syn(self) -> bool:
        """TCP SYN without ACK: the connection-attempt signature used by SYN-flood rules."""
        return (self.tcp_flags is not None and bool(self.tcp_flags & TCP_SYN)
                and not self.tcp_flags & TCP_ACK)


def _clean_name(value: Any) -> str:
    text = value.decode("utf-8", errors="replace") if isinstance(value, bytes) else str(value)
    return text.rstrip(".")[:MAX_NAME_LEN]


def _parse_dns(dns_layer: Any) -> DnsRecord:
    """Parse a Scapy DNS layer. Anything inconsistent is flagged malformed, never raised."""
    try:
        txid: int | None = int(dns_layer.id)
        is_response = bool(dns_layer.qr)
        rcode = int(dns_layer.rcode)
    except Exception:
        return DnsRecord(None, False, 0, "", (), malformed=True)
    qname, answers, malformed = "", [], False
    try:
        qd = dns_layer.qd
        if qd is not None:
            first = qd[0] if isinstance(qd, (list, tuple)) else qd
            if getattr(first, "qname", None):
                qname = _clean_name(first.qname)
        an = dns_layer.an
        records: list[Any] = []
        if isinstance(an, (list, tuple)):          # Scapy >= 2.6: PacketListField
            records = list(an)[:64]
        else:                                      # older Scapy: linked payload chain
            node = an
            while node is not None and hasattr(node, "rdata") and len(records) < 64:
                records.append(node)
                node = getattr(node, "payload", None)
        for rec in records[:MAX_DNS_ANSWERS]:
            data = rec.rdata
            if isinstance(data, (bytes, str)):
                answers.append(_clean_name(data))
        # fewer records than the header promises -> truncated/inconsistent message
        if is_response and int(dns_layer.ancount or 0) > len(records):
            malformed = True
    except Exception:
        malformed = True
    return DnsRecord(txid, is_response, rcode, qname, tuple(answers), malformed)


def _clean_device_hostname(raw: str) -> str | None:
    """Return a clean LAN device hostname (strip .local, ignore service-discovery meta-names)."""
    name = raw.strip().rstrip(".")
    if name.lower().endswith(".local"):
        name = name[:-6]
    if not name or name.startswith("_") or name.lower() in ("localhost", "local", "ip6-localhost"):
        return None
    if "." in name and all(part.isdigit() for part in name.split(".")):
        return None
    if not (2 <= len(name) <= 63):
        return None
    if any(ord(c) < 32 or c in " /\\@:" for c in name):
        return None
    return name


def _parse_mdns_hostname(dns_layer: Any) -> str | None:
    """Extract an announced device hostname from an mDNS (UDP 5353) response."""
    try:
        if not bool(dns_layer.qr):
            return None
        an = dns_layer.an
        records: list[Any] = []
        if isinstance(an, (list, tuple)):
            records = list(an)[:16]
        else:
            node = an
            while node is not None and hasattr(node, "rrname") and len(records) < 16:
                records.append(node)
                node = getattr(node, "payload", None)
        for rec in records:
            rrtype = getattr(rec, "type", None)
            if rrtype in (1, 28):  # A or AAAA record: rrname is the host's .local name
                rrname = getattr(rec, "rrname", None)
                if rrname:
                    cleaned = _clean_device_hostname(_clean_name(rrname))
                    if cleaned:
                        return cleaned
    except Exception:
        return None
    return None


def _parse_nbns_hostname(pkt: Any) -> str | None:
    """Extract a NetBIOS hostname from UDP port 137 (NBNS) if present."""
    try:
        from scapy.all import Raw
        if not pkt.haslayer(Raw):
            return None
        data = bytes(pkt[Raw].load)
        # NBNS header is 12 bytes, followed by 1-byte length (0x20 = 32) and 32-byte half-ASCII encoded name
        if len(data) >= 46 and data[12] == 0x20:
            encoded = data[13:45]
            chars = []
            for i in range(0, 30, 2):  # first 15 chars are the NetBIOS name; byte 15 is suffix
                hi = encoded[i] - ord("A")
                lo = encoded[i + 1] - ord("A")
                if not (0 <= hi <= 15 and 0 <= lo <= 15):
                    return None
                chars.append(chr((hi << 4) | lo))
            name = "".join(chars).strip("\x00 ")
            return _clean_device_hostname(name)
    except Exception:
        return None
    return None


def _parse_dhcp(pkt: Any) -> DhcpRecord | None:
    from scapy.all import BOOTP, DHCP  # type: ignore[attr-defined]
    if not pkt.haslayer(BOOTP):
        return None
    try:
        raw = bytes(pkt[BOOTP].chaddr)[:6]
        mac = ":".join(f"{b:02x}" for b in raw) if len(raw) == 6 else None
        hostname = requested = msg = None
        if pkt.haslayer(DHCP):
            for opt in pkt[DHCP].options:
                if not isinstance(opt, tuple) or len(opt) < 2:
                    continue
                key, val = opt[0], opt[1]
                if key == "hostname":
                    hostname = _clean_name(val)
                elif key == "requested_addr":
                    requested = str(val)
                elif key == "message-type":
                    msg = int(val)
        return DhcpRecord(mac, hostname, requested, msg)
    except Exception:
        return None


def normalize_packet(pkt: Any) -> PacketRecord | None:
    """Return a PacketRecord, or None if the packet is not ARP or IPv4 (unsupported, e.g. IPv6).

    Raises only for genuinely broken packet objects; the capture service counts those as errors.
    """
    from scapy.all import ARP, DNS, ICMP, IP, TCP, UDP, Ether, Raw  # type: ignore[attr-defined]

    ts = float(pkt.time)
    length = len(pkt)
    eth_src = eth_dst = None
    if pkt.haslayer(Ether):
        eth_src, eth_dst = pkt[Ether].src, pkt[Ether].dst

    if pkt.haslayer(ARP):
        a = pkt[ARP]
        return PacketRecord(ts, length, eth_src, eth_dst, "ARP", arp_op=int(a.op),
                            arp_psrc=a.psrc, arp_hwsrc=a.hwsrc, arp_pdst=a.pdst)
    if not pkt.haslayer(IP):
        return None

    ip = pkt[IP]
    fields: dict[str, Any] = {"ip_src": ip.src, "ip_dst": ip.dst}
    proto = "OTHER"
    if pkt.haslayer(TCP):
        t = pkt[TCP]
        proto = "TCP"
        fields.update(sport=int(t.sport), dport=int(t.dport), tcp_flags=int(t.flags))
    elif pkt.haslayer(UDP):
        u = pkt[UDP]
        proto = "UDP"
        fields.update(sport=int(u.sport), dport=int(u.dport))
        if {fields["sport"], fields["dport"]} & {67, 68}:
            fields["dhcp"] = _parse_dhcp(pkt)
        if 53 in (fields["sport"], fields["dport"]):
            if pkt.haslayer(DNS):
                fields["dns"] = _parse_dns(pkt[DNS])
            elif pkt.haslayer(Raw):      # port 53 but undecodable -> malformed DNS evidence
                fields["dns"] = DnsRecord(None, False, 0, "", (), malformed=True)
        if 5353 in (fields["sport"], fields["dport"]) and pkt.haslayer(DNS):
            fields["device_hostname"] = _parse_mdns_hostname(pkt[DNS])
        elif 5355 in (fields["sport"], fields["dport"]) and pkt.haslayer(DNS):
            dns_l = pkt[DNS]
            if bool(getattr(dns_l, "qr", 0)):
                parsed = _parse_dns(dns_l)
                if parsed.qname:
                    fields["device_hostname"] = _clean_device_hostname(parsed.qname)
        elif 137 in (fields["sport"], fields["dport"]):
            fields["device_hostname"] = _parse_nbns_hostname(pkt)
    elif pkt.haslayer(ICMP):
        proto = "ICMP"
    return PacketRecord(ts, length, eth_src, eth_dst, proto, **fields)
