"""Packet capture (Scapy + Npcap) -> PacketInfo. Scapy is imported lazily so the
rest of the application and the tests work without Npcap installed."""
from .models import DnsInfo, PacketInfo


def list_interfaces():
    """Return [(name, description, ip)] of usable capture interfaces."""
    from scapy.interfaces import get_working_ifaces
    out = []
    for i in get_working_ifaces():
        out.append((i.name, getattr(i, "description", "") or i.name, getattr(i, "ip", "") or ""))
    return out


def _first(x):
    if x is None:
        return None
    if hasattr(x, "qname") or hasattr(x, "rdata"):
        return x
    try:
        return x[0]
    except Exception:
        return None


def _parse_dns(d):
    info = DnsInfo(txid=int(d.id), is_response=bool(d.qr), rcode=int(d.rcode))
    try:
        q = _first(d.qd)
        if q is not None and getattr(q, "qname", None):
            qn = q.qname
            info.qname = (qn.decode(errors="ignore") if isinstance(qn, bytes) else str(qn)).rstrip(".")
        seen, rr = 0, d.an
        if isinstance(rr, (list, tuple)):
            rrs = list(rr)
        else:
            rrs = []
            while rr is not None and hasattr(rr, "rdata"):
                rrs.append(rr)
                rr = getattr(rr, "payload", None)
        for r in rrs:
            seen += 1
            data = r.rdata
            if isinstance(data, bytes):
                data = data.decode(errors="ignore")
            if isinstance(data, str):
                info.answers.append(data.rstrip("."))
        # fewer records than the header promises => truncated / malformed (heuristic)
        if info.is_response and int(d.ancount) > seen:
            info.malformed = True
    except Exception:
        info.malformed = True
    return info


def packet_to_info(pkt):
    from scapy.all import ARP, DNS, ICMP, IP, TCP, UDP, Ether
    try:
        info = PacketInfo(ts=float(pkt.time), length=len(pkt))
        if pkt.haslayer(Ether):
            info.eth_src, info.eth_dst = pkt[Ether].src, pkt[Ether].dst
        if pkt.haslayer(ARP):
            a = pkt[ARP]
            info.proto, info.arp_op = "ARP", int(a.op)
            info.arp_psrc, info.arp_hwsrc, info.arp_pdst = a.psrc, a.hwsrc, a.pdst
            return info
        if not pkt.haslayer(IP):
            return info
        ip = pkt[IP]
        info.ip_src, info.ip_dst = ip.src, ip.dst
        if pkt.haslayer(TCP):
            t = pkt[TCP]
            info.proto, info.sport, info.dport, info.tcp_flags = "TCP", int(t.sport), int(t.dport), int(t.flags)
        elif pkt.haslayer(UDP):
            u = pkt[UDP]
            info.proto, info.sport, info.dport = "UDP", int(u.sport), int(u.dport)
        elif pkt.haslayer(ICMP):
            info.proto = "ICMP"
        if pkt.haslayer(DNS) and 53 in (info.sport, info.dport):
            info.dns = _parse_dns(pkt[DNS])
        return info
    except Exception:
        return None


class Sniffer:
    def __init__(self, iface, on_packet, bpf=""):
        self.iface, self.on_packet, self.bpf, self._s = iface, on_packet, bpf, None

    def start(self):
        from scapy.all import AsyncSniffer
        self._s = AsyncSniffer(iface=self.iface or None, prn=self._handle,
                               store=False, filter=self.bpf or None)
        self._s.start()

    def stop(self):
        if self._s is not None:
            try:
                self._s.stop()
            except Exception:
                pass
            self._s = None

    def _handle(self, pkt):
        info = packet_to_info(pkt)
        if info is not None:
            self.on_packet(info)
