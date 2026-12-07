import os
import random
import tempfile
import unittest

import numpy as np

from wifidefender.anomaly import AnomalyModel, WindowAggregator
from wifidefender.config import Settings
from wifidefender.engine import DetectionEngine
from wifidefender.models import DnsInfo, PacketInfo
from wifidefender.storage import AlertStore
from wifidefender import simulator as sim


def arp(ts, ip, mac):
    return PacketInfo(ts, 42, "ARP", arp_op=2, arp_psrc=ip, arp_hwsrc=mac, eth_src=mac)


def dns(ts, tx, name, resp, answers=(), src="192.168.1.1", malformed=False):
    return PacketInfo(ts, 100, "UDP", ip_src=src, ip_dst="192.168.1.20",
                      sport=53 if resp else 50000, dport=50000 if resp else 53,
                      dns=DnsInfo(tx, resp, name, answers=list(answers), malformed=malformed))


class RuleTests(unittest.TestCase):
    def setUp(self):
        self.s = Settings(gateway_ip="192.168.1.1")
        self.e = DetectionEngine(self.s)
        self.e.model.model = None        # no ML in rule tests

    def test_arp_spoof_detected_and_gateway_is_critical(self):
        self.assertEqual(self.e.process(arp(1, "192.168.1.1", "aa:aa:aa:00:00:01")), [])
        out = self.e.process(arp(2, "192.168.1.1", "de:ad:be:ef:00:66"))
        self.assertEqual([a.type for a in out], ["ARP spoofing"])
        self.assertEqual(out[0].severity, "CRITICAL")

    def test_arp_same_mac_is_quiet(self):
        for t in range(5):
            self.assertEqual(self.e.process(arp(t, "192.168.1.5", "aa:bb:cc:dd:ee:01")), [])

    def test_arp_cooldown_suppresses_repeats(self):
        self.e.process(arp(1, "192.168.1.9", "aa:aa:aa:aa:aa:01"))
        first = self.e.process(arp(2, "192.168.1.9", "bb:bb:bb:bb:bb:02"))
        self.e.process(arp(3, "192.168.1.9", "aa:aa:aa:aa:aa:01"))
        again = self.e.process(arp(4, "192.168.1.9", "bb:bb:bb:bb:bb:02"))
        self.assertEqual(len(first), 1)
        self.assertEqual(again, [])

    def test_one_mac_many_ips(self):
        out = []
        for i in range(6):
            out += self.e.process(arp(i, f"192.168.1.{100 + i}", "de:ad:be:ef:00:01"))
        self.assertTrue(any("claiming" in a.message for a in out))

    def test_dns_conflicting_answers(self):
        self.e.process(dns(1, 7, "bank.example", False))
        self.e.process(dns(1.1, 7, "bank.example", True, ["93.184.216.34"]))
        out = self.e.process(dns(1.2, 7, "bank.example", True, ["10.66.66.66"]))
        self.assertEqual([a.type for a in out], ["DNS spoofing"])

    def test_dns_normal_is_quiet(self):
        self.e.process(dns(1, 7, "a.com", False))
        self.assertEqual(self.e.process(dns(1.1, 7, "a.com", True, ["1.2.3.4"])), [])

    def test_dns_unsolicited_after_grace(self):
        self.e.process(dns(1, 1, "a.com", False))
        out = self.e.process(dns(30, 999, "evil.com", True, ["6.6.6.6"]))
        self.assertTrue(any("Unsolicited" in a.message for a in out))

    def test_dns_malformed(self):
        self.e.process(dns(1, 1, "a.com", False))
        out = self.e.process(dns(1.1, 1, "a.com", True, malformed=True))
        self.assertTrue(any("Malformed" in a.message for a in out))

    def test_syn_flood(self):
        out = []
        for i in range(150):
            out += self.e.process(PacketInfo(10 + i * 0.001, 60, "TCP", ip_src="192.168.1.66",
                                             ip_dst="192.168.1.20", tcp_flags=0x02))
        self.assertTrue(any("SYN flood" in a.message for a in out))

    def test_normal_ack_traffic_is_not_dos(self):
        out = []
        for i in range(500):
            out += self.e.process(PacketInfo(10 + i * 0.001, 1400, "TCP", ip_src="1.1.1.1",
                                             ip_dst="192.168.1.20", tcp_flags=0x10))
        self.assertEqual([a for a in out if a.type == "DoS attempt"], [])

    def test_ignore_sources(self):
        self.s.ignore_sources = ["192.168.1.20"]
        e = DetectionEngine(self.s)
        out = []
        for i in range(4000):
            out += e.process(PacketInfo(5 + i * 0.0001, 60, "UDP", ip_src="192.168.1.20", ip_dst="8.8.8.8"))
        self.assertEqual(out, [])


class AnomalyTests(unittest.TestCase):
    def _normal_window(self, t, rng):
        a = WindowAggregator()
        n = int(rng.integers(25, 60))
        for i in range(n):
            a.add(PacketInfo(t + i / n * 0.9, int(rng.integers(60, 1400)),
                             rng.choice(["TCP", "UDP"]), ip_src=f"10.0.0.{rng.integers(1, 6)}",
                             ip_dst="10.0.0.20", tcp_flags=0x10))
        return a.tick(t + 2)[0]

    def test_model_flags_burst_not_normal(self):
        rng = np.random.default_rng(1)
        wins = [self._normal_window(i * 3.0, rng) for i in range(300)]
        with tempfile.TemporaryDirectory() as d:
            m = AnomalyModel(os.path.join(d, "m.joblib"), margin=0.05)
            m.train([w["vec"] for w in wins])
            fresh = [self._normal_window(2000 + i * 3.0, rng) for i in range(100)]
            fp = sum(m.is_anomalous(w["vec"]) for w in fresh)
            self.assertLessEqual(fp, 5)                       # <=5% false positives
            a = WindowAggregator()
            for i in range(3000):                             # flood from one host
                a.add(PacketInfo(5000 + i / 3000 * 0.9, 60, "TCP", ip_src="10.0.0.66",
                                 ip_dst="10.0.0.20", tcp_flags=0x02))
            self.assertTrue(m.is_anomalous(a.tick(5002)[0]["vec"]))
            m2 = AnomalyModel(m.path)
            self.assertTrue(m2.load())                        # persisted model reloads


class FallbackTests(unittest.TestCase):
    def test_numpy_isolation_forest_flags_outliers(self):
        from wifidefender.anomaly import SimpleIsolationForest
        rng = np.random.default_rng(2)
        X = rng.normal(0, 1, size=(400, 4))
        m = SimpleIsolationForest(n_estimators=100).fit(X)
        inliers = m.decision_function(rng.normal(0, 1, size=(100, 4)))
        outliers = m.decision_function(np.full((5, 4), 9.0))
        self.assertLess(float((inliers < 0).mean()), 0.1)
        self.assertTrue((outliers < 0).all())

    def test_model_falls_back_when_sklearn_unavailable(self):
        import sys
        from unittest import mock
        rng = np.random.default_rng(3)
        X = rng.normal(0, 1, size=(200, 11))
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(sys.modules, {"sklearn.ensemble": None}):
            m = AnomalyModel(os.path.join(d, "m.joblib"))
            m.train(X)
            self.assertEqual(m.backend, "built-in NumPy fallback")
            self.assertTrue(m.is_anomalous(np.full(11, 50.0)))
            self.assertTrue(AnomalyModel(m.path).load())


class EngineTests(unittest.TestCase):
    def test_simulated_attacks_all_detected_and_logged(self):
        random.seed(3)
        with tempfile.TemporaryDirectory() as d:
            s = Settings(gateway_ip=sim.GW_IP)
            store = AlertStore(os.path.join(d, "a.db"))
            e = DetectionEngine(s, store)
            e.model.model = None
            t = 1000.0
            e.process(sim.normal_packets(t, 1)[0])
            for p in sim.normal_packets(t, 2):
                e.process(p)
            e.process(arp(t + 1, sim.GW_IP, sim.GW_MAC))
            e.process(arp(t + 2, sim.GW_IP, sim.ATTACKER_MAC))
            tx = 4242
            e.process(dns(t + 3, tx, "bank.example", False, src=sim.ME_IP))
            e.process(dns(t + 3.1, tx, "bank.example", True, ["93.184.216.34"]))
            e.process(dns(t + 3.2, tx, "bank.example", True, ["10.66.66.66"]))
            for i in range(300):
                e.process(PacketInfo(t + 4 + i * 0.001, 60, "TCP", ip_src=sim.ATTACKER_IP,
                                     ip_dst=sim.ME_IP, tcp_flags=0x02))
            types = {r[2] for r in store.query()}
            self.assertEqual(types, {"ARP spoofing", "DNS spoofing", "DoS attempt"})
            self.assertEqual(len(store.query(severity="CRITICAL")), 1)
            self.assertEqual(len(store.query(text="SYN flood")), 1)
            out = os.path.join(d, "x.csv")
            store.export_csv(out)
            with open(out, encoding='utf-8') as fh:
                self.assertEqual(len(fh.read().strip().splitlines()), store.count() + 1)
            store.close()                     # Windows cannot delete an open SQLite file

    def test_baseline_learning_trains_model(self):
        with tempfile.TemporaryDirectory() as d:
            s = Settings(baseline_seconds=40)
            os.environ["APPDATA"] = d
            e = DetectionEngine(s)
            e.model.model = None
            e.model.path = os.path.join(d, "b.joblib")
            e.start_baseline(40)
            msgs = []
            e.on_status.append(msgs.append)
            rng = random.Random(5)
            for sec in range(60):
                for i in range(rng.randint(20, 50)):
                    e.process(PacketInfo(sec + i / 60, rng.randint(60, 1400), "TCP", ip_src="10.0.0.2",
                                         ip_dst="10.0.0.3", tcp_flags=0x10))
            self.assertFalse(e.learning)
            self.assertTrue(e.model.ready)
            self.assertTrue(any("trained" in m for m in msgs))


if __name__ == "__main__":
    unittest.main()
