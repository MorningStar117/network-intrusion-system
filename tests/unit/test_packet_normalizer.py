import dataclasses

import pytest

from tests.fixtures import packets as p
from wifi_defender.capture.packet_normalizer import PacketRecord, normalize_packet


def test_arp_reply():
    r = normalize_packet(p.arp_reply())
    assert (r.proto, r.arp_op, r.arp_psrc, r.arp_hwsrc) == ("ARP", 2, p.GW_IP, p.GW_MAC)
    assert r.ts == 1000.0 and r.length > 0


def test_arp_request():
    r = normalize_packet(p.arp_request())
    assert r.arp_op == 1 and r.eth_dst == "ff:ff:ff:ff:ff:ff"


def test_tcp_syn_vs_synack():
    syn = normalize_packet(p.tcp_syn())
    assert syn.proto == "TCP" and syn.is_syn and syn.dport == 443
    assert not normalize_packet(p.tcp_synack()).is_syn          # SYN+ACK is not a new attempt


def test_icmp_and_other_udp():
    assert normalize_packet(p.icmp_echo()).proto == "ICMP"
    u = normalize_packet(p.udp_other())
    assert u.proto == "UDP" and u.dns is None


def test_dns_query_and_response():
    q = normalize_packet(p.dns_query("example.com", txid=0xBEEF)).dns
    assert (q.txid, q.is_response, q.qname, q.malformed) == (0xBEEF, False, "example.com", False)
    r = normalize_packet(p.dns_response("example.com", "9.9.9.9")).dns
    assert r.is_response and r.answers == ("9.9.9.9",) and not r.malformed


def test_dns_truncated_is_flagged_malformed_not_raised():
    assert normalize_packet(p.dns_truncated_response()).dns.malformed


def test_port53_garbage_is_flagged_malformed():
    assert normalize_packet(p.dns_garbage()).dns.malformed


@pytest.mark.parametrize("make", [p.ipv6_packet, p.non_ip_frame])
def test_unsupported_returns_none(make):
    assert normalize_packet(make()) is None


def test_record_contains_no_payload():
    r = normalize_packet(p.udp_other())
    assert b"secret-payload-bytes" not in repr(r).encode()
    names = {f.name for f in dataclasses.fields(PacketRecord)}
    assert not names & {"payload", "raw", "data", "load"}


def test_record_is_immutable():
    r = normalize_packet(p.tcp_syn())
    with pytest.raises(dataclasses.FrozenInstanceError):
        r.proto = "UDP"


def test_long_dns_name_is_truncated():
    r = normalize_packet(p.dns_query("a" * 60 + ".example.com"))
    assert len(r.dns.qname) <= 255
