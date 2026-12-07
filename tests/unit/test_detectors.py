from dataclasses import replace

from wifi_defender.capture.packet_normalizer import DnsRecord, PacketRecord
from wifi_defender.core.config import Settings
from wifi_defender.detection.arp_detector import ArpDetector
from wifi_defender.detection.dns_detector import DnsDetector
from wifi_defender.detection.dos_detector import DosDetector
from wifi_defender.detection.engine import DetectionEngine
from wifi_defender.detection.event_models import Severity

GW, GWM = "192.168.1.1", "aa:aa:aa:aa:aa:01"
ATT = "de:ad:be:ef:00:66"
S = Settings(gateway_ip=GW)


def arp(ip, mac, ts, eth=None, op=2):
    return PacketRecord(ts, 60, eth or mac, "ff:ff:ff:ff:ff:ff", "ARP", arp_op=op, arp_psrc=ip,
                        arp_hwsrc=mac, arp_pdst="192.168.1.20")


def ip(src, dst, ts, proto="TCP", flags=0x10, **kw):
    return PacketRecord(ts, 100, "11:11:11:11:11:11", "22:22:22:22:22:22", proto, ip_src=src,
                        ip_dst=dst, tcp_flags=flags if proto == "TCP" else None, **kw)


def dns(src, dst, ts, txid, name, response=False, answers=(), malformed=False, rcode=0):
    return replace(ip(src, dst, ts, "UDP", sport=53 if response else 5000,
                      dport=5000 if response else 53),
                   dns=DnsRecord(txid, response, rcode, name, tuple(answers), malformed))


# ---------------- ARP ----------------
def test_arp_normal_traffic_no_events():
    d = ArpDetector(S)
    out = []
    for t in range(50):
        out += d.process(arp(GW, GWM, 1000 + t))
        out += d.process(arp("192.168.1.30", "bb:bb:bb:bb:bb:30", 1000 + t))
    assert out == []


def test_arp_gateway_change_is_high_then_critical_when_repeated():
    d = ArpDetector(S)
    d.process(arp(GW, GWM, 1000))
    first = d.process(arp(GW, ATT, 1001))
    assert [e.severity for e in first] == [Severity.HIGH] and first[0].rule_id == "ARP-001"
    assert first[0].evidence["previous_mac"] == GWM and first[0].evidence["new_mac"] == ATT
    d.process(arp(GW, GWM, 1002))          # flip-flop back
    third = d.process(arp(GW, ATT, 1003))
    assert third[0].severity is Severity.CRITICAL and third[0].evidence["corroborated"]


def test_arp_non_gateway_single_change_is_only_low():
    d = ArpDetector(S)
    d.process(arp("192.168.1.30", "bb:bb:bb:bb:bb:30", 1000))
    out = d.process(arp("192.168.1.30", "cc:cc:cc:cc:cc:30", 1001))
    assert out[0].severity is Severity.LOW
    assert "may be harmless" in out[0].description and "DHCP" in out[0].description


def test_arp_trusted_mac_exempt_except_for_gateway():
    s = Settings(gateway_ip=GW, trusted_macs=["cc:cc:cc:cc:cc:30"])
    d = ArpDetector(s)
    d.process(arp("192.168.1.30", "bb:bb:bb:bb:bb:30", 1000))
    assert d.process(arp("192.168.1.30", "cc:cc:cc:cc:cc:30", 1001)) == []
    d.process(arp(GW, GWM, 1002))
    assert d.process(arp(GW, "cc:cc:cc:cc:cc:30", 1003))        # still flagged on gateway IP


def test_arp_binding_expires_so_old_change_is_not_flagged():
    d = ArpDetector(S, ttl=100)
    d.process(arp("192.168.1.30", "bb:bb:bb:bb:bb:30", 1000))
    d.process(arp("192.168.1.99", "dd:dd:dd:dd:dd:99", 1500))      # triggers expiry sweep
    assert d.process(arp("192.168.1.30", "cc:cc:cc:cc:cc:30", 1600)) == []


def test_arp_one_mac_many_ips_boundary():
    s = Settings(gateway_ip=GW, arp_max_ips_per_mac=5)
    d = ArpDetector(s)
    out = []
    for i in range(5):
        out += d.process(arp(f"192.168.1.{100 + i}", ATT, 1000 + i))
    assert not any(e.rule_id == "ARP-002" for e in out)          # exactly at the limit: no alert
    out = d.process(arp("192.168.1.200", ATT, 1010))
    assert any(e.rule_id == "ARP-002" for e in out)


def test_arp_gateway_mac_not_flagged_as_multi_ip_proxy():
    d = ArpDetector(S)
    d.process(arp(GW, GWM, 1000))
    out = []
    for i in range(10):
        out += d.process(arp(f"192.168.1.{100 + i}", GWM, 1001 + i))   # router proxy-ARPing
    assert not any(e.rule_id == "ARP-002" for e in out)


def test_arp_eth_mismatch_low():
    d = ArpDetector(S)
    out = d.process(arp("192.168.1.40", "bb:bb:bb:bb:bb:40", 1000, eth="ee:ee:ee:ee:ee:ee"))
    assert [e.rule_id for e in out] == ["ARP-003"] and out[0].severity is Severity.LOW


def test_arp_probe_and_malformed_ignored():
    d = ArpDetector(S)
    assert d.process(arp("0.0.0.0", "bb:bb:bb:bb:bb:40", 1000)) == []
    assert d.process(ip("1.1.1.1", "2.2.2.2", 1000)) == []


# ---------------- DNS ----------------
def test_dns_normal_query_response_no_events():
    d = DnsDetector(S)
    out = []
    for i in range(20):
        t = 1000 + i
        out += d.process(dns("192.168.1.20", GW, t, i, "example.com"))
        out += d.process(dns(GW, "192.168.1.20", t + 0.01, i, "example.com", True, ["1.2.3.4"]))
    assert out == []


def test_dns_conflicting_answers_same_query():
    d = DnsDetector(S)
    d.process(dns("192.168.1.20", GW, 1000, 7, "bank.example"))
    assert d.process(dns(GW, "192.168.1.20", 1000.01, 7, "bank.example", True, ["1.1.1.1"])) == []
    out = d.process(dns("192.168.1.66", "192.168.1.20", 1000.02, 7, "bank.example", True, ["6.6.6.6"]))
    r = [e for e in out if e.rule_id == "DNS-001"]
    assert r and r[0].severity is Severity.HIGH
    assert r[0].evidence["first_answer"] == ["1.1.1.1"] and r[0].evidence["second_answer"] == ["6.6.6.6"]


def test_dns_same_answer_retransmit_not_conflict():
    d = DnsDetector(S)
    d.process(dns("192.168.1.20", GW, 1000, 7, "a.example"))
    d.process(dns(GW, "192.168.1.20", 1000.01, 7, "a.example", True, ["1.1.1.1"]))
    out = d.process(dns(GW, "192.168.1.20", 1000.02, 7, "a.example", True, ["1.1.1.1"]))
    assert not any(e.rule_id == "DNS-001" for e in out)


def test_dns_round_robin_different_queries_not_conflict():
    d = DnsDetector(S)
    for txid, ans in ((1, "1.1.1.1"), (2, "2.2.2.2")):          # different transactions
        d.process(dns("192.168.1.20", GW, 1000 + txid, txid, "cdn.example"))
        out = d.process(dns(GW, "192.168.1.20", 1000.1 + txid, txid, "cdn.example", True, [ans]))
        assert not any(e.rule_id == "DNS-001" for e in out)


def test_dns_unmatched_response_after_grace_only():
    d = DnsDetector(S)
    first = d.process(dns(GW, "192.168.1.20", 1000, 9, "x.example", True, ["1.1.1.1"]))
    assert first == []                                           # inside start-up grace period
    later = d.process(dns(GW, "192.168.1.20", 1010, 10, "y.example", True, ["1.1.1.1"]))
    assert later and later[0].rule_id == "DNS-002" and "not proof" in later[0].description


def test_dns_response_from_other_server():
    d = DnsDetector(S)
    d.process(dns("192.168.1.20", GW, 1000, 5, "a.example"))
    out = d.process(dns("192.168.1.66", "192.168.1.20", 1000.1, 5, "a.example", True, ["9.9.9.9"]))
    wrong = [e for e in out if e.rule_id == "DNS-002"]
    assert wrong and wrong[0].evidence["queried_server"] == GW
    assert wrong[0].evidence["answering_server"] == "192.168.1.66"


def test_dns_malformed_flagged():
    d = DnsDetector(S)
    out = d.process(dns(GW, "192.168.1.20", 1000, 0, "", True, malformed=True))
    assert any(e.rule_id == "DNS-003" for e in out)
    bad = replace(dns(GW, "192.168.1.20", 1001, 0, "", True), dns=DnsRecord(None, False, 0, "", (), True))
    assert any(e.rule_id == "DNS-003" for e in DnsDetector(S).process(bad))


def test_dns_flood_threshold_boundary():
    s = Settings(gateway_ip=GW, dns_response_threshold=10)
    d = DnsDetector(s)
    out = []
    for i in range(10):                                           # exactly threshold: no alert
        out += d.process(dns(GW, "192.168.1.20", 1000 + i * 0.01, i, "a.example", True, ["1.1.1.1"]))
    assert not any(e.rule_id == "DNS-004" for e in out)
    out = d.process(dns(GW, "192.168.1.20", 1000.5, 99, "a.example", True, ["1.1.1.1"]))
    assert any(e.rule_id == "DNS-004" for e in out)


def test_dns_state_is_bounded():
    d = DnsDetector(S)
    for i in range(25_000):
        d.process(dns("192.168.1.20", GW, 1000, i % 60000, f"n{i}.example"))
    assert len(d._pending) <= 20_000


# ---------------- DoS ----------------
def test_dos_pps_boundary_and_escalation():
    s = Settings(dos_pps_threshold=100)
    d = DosDetector(s)
    out = []
    for i in range(100):
        out += d.process(ip("192.168.1.50", "192.168.1.20", 1000 + i / 1000))
    assert out == []                                              # exactly at threshold
    out = d.process(ip("192.168.1.50", "192.168.1.20", 1000.5))
    assert out[0].rule_id == "DOS-001" and out[0].severity is Severity.MEDIUM
    assert out[0].evidence["threshold_per_s"] == 100 and out[0].evidence["observed_per_s"] == 101
    high = []
    for i in range(250):
        high += d.process(ip("192.168.1.50", "192.168.1.20", 1000.6 + i / 10000))
    assert any(e.severity is Severity.HIGH for e in high)


def test_dos_window_resets_each_second():
    d = DosDetector(Settings(dos_pps_threshold=100))
    out = []
    for sec in range(5):
        for i in range(90):                                       # 90/s for 5 s: never exceeds
            out += d.process(ip("192.168.1.50", "192.168.1.20", 1000 + sec + i / 1000))
    assert out == []


def test_dos_syn_and_icmp_rules():
    s = Settings(dos_syn_threshold=20, dos_icmp_threshold=30)
    d = DosDetector(s)
    out = []
    for i in range(25):
        out += d.process(ip("192.168.1.50", "192.168.1.20", 1000 + i / 1000, flags=0x02))
    assert any(e.rule_id == "DOS-002" for e in out)
    d2, out = DosDetector(s), []
    for i in range(35):
        out += d2.process(ip("192.168.1.50", "192.168.1.20", 1000 + i / 1000, proto="ICMP"))
    assert any(e.rule_id == "DOS-003" for e in out)


def test_dos_synack_replies_do_not_count_as_syn_flood():
    d = DosDetector(Settings(dos_syn_threshold=20))
    out = []
    for i in range(100):
        out += d.process(ip("192.168.1.20", "192.168.1.50", 1000 + i / 1000, flags=0x12))
    assert not any(e.rule_id == "DOS-002" for e in out)


def test_dos_trusted_source_excluded():
    d = DosDetector(Settings(dos_pps_threshold=50, trusted_ips=["192.168.1.20"]))
    out = []
    for i in range(500):
        out += d.process(ip("192.168.1.20", "8.8.8.8", 1000 + i / 10000))
    assert out == []


def test_dos_distributed_to_one_destination():
    d = DosDetector(Settings(dos_pps_threshold=100, trusted_ips=[f"10.0.0.{i}" for i in range(1, 6)]))
    out = []
    for i in range(110):
        out += d.process(ip(f"10.0.0.{1 + i % 5}", "192.168.1.20", 1000 + i / 1000))
    assert any(e.rule_id == "DOS-004" for e in out)


# ---------------- engine ----------------
def test_engine_isolates_failing_detector_and_counts():
    eng = DetectionEngine(S)

    class Boom:
        name = "boom"

        def process(self, rec):
            raise RuntimeError("bug")

        def tick(self, now):
            return []

        def configure(self, s):
            pass
    eng.detectors.insert(0, Boom())                               # type: ignore[arg-type]
    got = []
    eng.sink = got.append
    eng.process(arp(GW, GWM, 1000))
    eng.process(arp(GW, ATT, 1001))
    assert eng.diagnostics.errors == 2 and got and got[0].rule_id == "ARP-001"
    assert eng.diagnostics.per_detector_errors["boom"] == 2


def test_engine_reconfigure_applies_new_thresholds():
    eng = DetectionEngine(Settings(dos_pps_threshold=1000))
    out = []
    for i in range(60):
        out += eng.process(ip("192.168.1.50", "192.168.1.20", 1000 + i / 1000))
    assert not out
    eng.configure(Settings(dos_pps_threshold=50))
    out = []
    for i in range(60):
        out += eng.process(ip("192.168.1.50", "192.168.1.20", 1002 + i / 1000))
    assert any(e.rule_id == "DOS-001" for e in out)


def test_events_never_claim_proof():
    d = ArpDetector(S)
    d.process(arp(GW, GWM, 1000))
    e = d.process(arp(GW, ATT, 1001))[0]
    assert "Possible" in e.description and e.limitations


def test_dos_flood_straddling_a_second_boundary_is_still_detected():
    """Regression: with fixed 1 s buckets a 4000 pkt/s flood split 2500+1500 across a boundary evaded 3000/s."""
    d = DosDetector(Settings(dos_pps_threshold=3000))
    out = []
    for i in range(4000):
        out += d.process(ip("192.168.1.66", "192.168.1.20", 1000.4 + i / 4000))      # 0.4 s into the second
    assert any(e.rule_id == "DOS-001" for e in out)


def test_dos_sliding_window_ignores_slow_steady_traffic_across_boundaries():
    d = DosDetector(Settings(dos_pps_threshold=100))
    out = []
    for i in range(600):                                  # steady 60 pkts/s for 10 s, boundaries everywhere
        out += d.process(ip("192.168.1.50", "192.168.1.20", 1000.37 + i / 60))
    assert out == []
