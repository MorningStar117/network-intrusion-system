"""Synthetic packets for tests. Built in memory - no real traffic, no personal data."""

from scapy.all import (  # type: ignore[attr-defined]
    ARP,
    DNS,
    DNSQR,
    DNSRR,
    ICMP,
    IP,
    TCP,
    UDP,
    Ether,
    IPv6,
    Raw,
)

GW_IP, GW_MAC = "192.168.1.1", "aa:aa:aa:aa:aa:01"
HOST_IP, HOST_MAC = "192.168.1.20", "bb:bb:bb:bb:bb:20"


def _eth(src="bb:bb:bb:bb:bb:01", dst="bb:bb:bb:bb:bb:02", **kw):
    """Explicit MACs: Scapy would otherwise try to resolve them on the network (ARP/ND probes)."""
    return Ether(src=src, dst=dst, **kw)


def _stamp(pkt, t=1000.0):
    """Round-trip through bytes so the packet is *dissected* exactly like a captured one."""
    out = Ether(bytes(pkt))
    out.time = t
    return out


def arp_reply(ip=GW_IP, mac=GW_MAC, t=1000.0):
    return _stamp(_eth(src=mac, dst=HOST_MAC) / ARP(op=2, psrc=ip, hwsrc=mac, pdst=HOST_IP), t)


def arp_request(t=1000.0):
    return _stamp(_eth(src=HOST_MAC, dst="ff:ff:ff:ff:ff:ff")
                  / ARP(op=1, psrc=HOST_IP, hwsrc=HOST_MAC, pdst=GW_IP), t)


def tcp_syn(src="192.168.1.50", dst=HOST_IP, t=1000.0):
    return _stamp(_eth() / IP(src=src, dst=dst) / TCP(sport=40000, dport=443, flags="S"), t)


def tcp_synack(t=1000.0):
    return _stamp(_eth() / IP(src=HOST_IP, dst="192.168.1.50") / TCP(sport=443, dport=40000,
                                                                       flags="SA"), t)


def icmp_echo(t=1000.0):
    return _stamp(_eth() / IP(src="192.168.1.50", dst=HOST_IP) / ICMP(), t)


def udp_other(t=1000.0):
    return _stamp(_eth() / IP(src="192.168.1.50", dst=HOST_IP) / UDP(sport=5000, dport=5001)
                  / Raw(b"secret-payload-bytes"), t)


def dns_query(name="example.com", txid=0x1234, t=1000.0):
    return _stamp(_eth() / IP(src=HOST_IP, dst=GW_IP) / UDP(sport=50000, dport=53)
                  / DNS(id=txid, qr=0, qd=DNSQR(qname=name)), t)


def dns_response(name="example.com", answer="93.184.216.34", txid=0x1234, t=1000.0):
    return _stamp(_eth() / IP(src=GW_IP, dst=HOST_IP) / UDP(sport=53, dport=50000)
                  / DNS(id=txid, qr=1, qd=DNSQR(qname=name),
                        an=DNSRR(rrname=name, type="A", rdata=answer), ancount=1), t)


def dns_truncated_response(t=1000.0):
    """Header claims 3 answers but carries one: inconsistent/malformed."""
    return _stamp(_eth() / IP(src=GW_IP, dst=HOST_IP) / UDP(sport=53, dport=50000)
                  / DNS(id=7, qr=1, qd=DNSQR(qname="a.example"),
                        an=DNSRR(rrname="a.example", type="A", rdata="1.2.3.4"), ancount=3), t)


def dns_garbage(t=1000.0):
    return _stamp(_eth() / IP(src=GW_IP, dst=HOST_IP) / UDP(sport=53, dport=50000)
                  / Raw(b"\x01"), t)


def ipv6_packet(t=1000.0):
    return _stamp(_eth() / IPv6(src="fe80::1", dst="fe80::2") / UDP(sport=1, dport=2), t)


def non_ip_frame(t=1000.0):
    return _stamp(_eth(type=0x88CC) / Raw(b"lldp"), t)
