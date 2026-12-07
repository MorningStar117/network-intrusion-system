import numpy as np
import pytest

from wifi_defender.analytics.aggregation import WindowAggregator
from wifi_defender.analytics.device_profiles import DeviceActivityStore
from wifi_defender.analytics.feature_extraction import (
    DEVICE_FEATURE_NAMES,
    FEATURE_NAMES,
    FEATURE_SET_VERSION,
    NetworkWindow,
    extract_features,
)
from wifi_defender.capture.packet_normalizer import DnsRecord, PacketRecord
from wifi_defender.discovery.inventory_service import InventoryService
from wifi_defender.ml.baseline import BaselineCollector
from wifi_defender.ml.model_registry import ModelLoadError, ModelRegistry
from wifi_defender.ml.scorer import AnomalyScorer, anomaly_event
from wifi_defender.ml.trainer import TrainingError, train_model
from wifi_defender.storage.database import Database

NETS = ["192.168.1.0/24"]
A, B = "00:11:22:33:44:55", "00:11:22:33:44:66"


def pkt(ts, src="192.168.1.20", dst="8.8.8.8", proto="TCP", length=100, flags=0x10, esrc=A, edst=B, **kw):
    return PacketRecord(ts, length, esrc, edst, proto, ip_src=src, ip_dst=dst,
                        tcp_flags=flags if proto == "TCP" else None, **kw)


def test_eleven_features_in_srs_order():
    assert FEATURE_NAMES == ["packet_count", "byte_count", "mean_packet_size", "distinct_sources",
                             "distinct_destinations", "arp_share", "dns_share", "tcp_share",
                             "udp_share", "syn_share", "busiest_source_share"]
    assert len(FEATURE_NAMES) == 11 and FEATURE_SET_VERSION == "net-v1"


def test_feature_values_and_empty_window():
    w = NetworkWindow(1, packets=10, bytes=1000, arp=1, dns=2, tcp=5, udp=4, syn=1,
                      sources={"a", "b"}, destinations={"c"}, top_source_packets=6)
    f = extract_features(w)
    assert f == [10.0, 1000.0, 100.0, 2.0, 1.0, 0.1, 0.2, 0.5, 0.4, 0.1, 0.6]
    assert extract_features(NetworkWindow(1)) is None                       # empty windows skipped


def test_aggregator_windows_close_on_next_second_and_count():
    got = []
    agg = WindowAggregator(lambda: NETS, on_network=got.append)
    for i in range(5):
        agg.on_packet(pkt(1000.1 + i * 0.1, proto="UDP" if i == 0 else "TCP", flags=0x02 if i == 1 else 0x10))
    agg.on_packet(pkt(1001.5, dns=DnsRecord(1, False, 0, "a", ())))        # next second closes the first
    w = got[0]
    assert (w.sec, w.packets, w.tcp, w.udp, w.syn, w.bytes) == (1000, 5, 4, 1, 1, 500)
    assert w.sources == {"192.168.1.20"} and w.destinations == {"8.8.8.8"} and w.top_source_packets == 5


def test_aggregator_flush_closes_idle_window_and_skips_gaps():
    got = []
    agg = WindowAggregator(lambda: NETS, on_network=got.append)
    agg.on_packet(pkt(1000.2))
    agg.flush(1000.5)
    assert got == []                       # still within the window
    agg.flush(1003.0)
    assert len(got) == 1
    agg.flush(1010.0)
    assert len(got) == 1                   # no empty windows emitted


def test_aggregator_late_packets_do_not_crash():
    got = []
    agg = WindowAggregator(lambda: NETS, on_network=got.append)
    agg.on_packet(pkt(1005.0))
    agg.on_packet(pkt(1003.0))             # arrives out of order
    agg.on_packet(pkt(1006.0))
    assert got[0].packets == 2


def test_per_device_direction_attribution():
    devs = {}
    agg = WindowAggregator(lambda: NETS, on_devices=lambda s, d: devs.update(d))
    agg.on_packet(pkt(1000.1, src="192.168.1.20", dst="8.8.8.8", esrc=A, edst="aa:aa:aa:aa:aa:01"))   # A -> internet
    agg.on_packet(pkt(1000.2, src="8.8.8.8", dst="192.168.1.20", esrc="aa:aa:aa:aa:aa:01", edst=A))   # internet -> A
    agg.on_packet(pkt(1001.0))
    a = devs[A]
    assert (a.packets_out, a.packets_in, a.bytes_out, a.bytes_in) == (1, 1, 100, 100)
    assert "aa:aa:aa:aa:aa:01" not in devs          # gateway MAC with non-local IPs is not credited as a LAN source


def test_device_store_rolls_up_minutes_and_upserts(tmp_path):
    db = Database(tmp_path / "d.db")
    db.migrate()
    inv = InventoryService(db)
    did, _ = inv.observe("ARP", mac=A, ip="192.168.1.20")
    store = DeviceActivityStore(db, lambda mac: inv.find_device(mac=mac))
    from wifi_defender.analytics.feature_extraction import DeviceWindow
    store.add(600, {A: DeviceWindow(A, packets=10, bytes=1000, packets_out=10, bytes_out=1000)})
    store.add(630, {A: DeviceWindow(A, packets=5, bytes=500, packets_in=5, bytes_in=500)})
    store.add(660, {A: DeviceWindow(A, packets=1, bytes=10)})            # new minute flushes the old one
    store.flush_all()
    rows = store.series(did, "1970-01-01T00:00:00.000Z")
    assert [r["packet_count"] for r in rows] == [15, 1]
    assert rows[0]["packets_out"] == 10 and rows[0]["packets_in"] == 5
    db.close()


# ---------------- ML ----------------
def normal_matrix(n, seed=0):
    rng = np.random.default_rng(seed)
    pk = rng.normal(80, 10, n).clip(20)
    mean = rng.normal(600, 40, n)
    return np.column_stack([pk, pk * mean, mean, rng.integers(3, 6, n), rng.integers(3, 8, n),
                            rng.normal(0.02, 0.005, n).clip(0), rng.normal(0.05, 0.01, n).clip(0),
                            rng.normal(0.7, 0.03, n), rng.normal(0.28, 0.03, n),
                            rng.normal(0.01, 0.003, n).clip(0), rng.normal(0.4, 0.05, n)])


def test_training_detects_obvious_outlier_and_quiet_on_normal():
    X = normal_matrix(600)
    res = train_model(X, FEATURE_NAMES, FEATURE_SET_VERSION, margin=0.05)
    sc = AnomalyScorer(res.bundle, 0.05)
    flagged_normal = np.mean([sc.score(list(r)).anomalous for r in normal_matrix(300, seed=7)])
    assert flagged_normal < 0.10
    flood = list(normal_matrix(1, seed=3)[0])
    flood[0], flood[1], flood[2], flood[9], flood[10] = 5000.0, 300000.0, 60.0, 0.95, 0.97
    r = sc.score(flood)
    assert r.anomalous and r.decision < -0.05
    assert r.deviations[0][0] in FEATURE_NAMES and abs(r.deviations[0][2]) > 5


def test_validation_split_is_time_ordered_and_reported():
    res = train_model(normal_matrix(500), FEATURE_NAMES, FEATURE_SET_VERSION, margin=0.05)
    v = res.validation
    assert v["n_train"] == 400 and v["n_validation"] == 100 and "time-ordered" in v["split"]
    assert 0 <= v["validation_false_positive_rate"] <= 1 and "0.05" in v["validation_flagged_fraction_by_margin"]


def test_reproducible_with_same_seed():
    X = normal_matrix(300)
    a = train_model(X, FEATURE_NAMES, FEATURE_SET_VERSION, 0.05)
    b = train_model(X, FEATURE_NAMES, FEATURE_SET_VERSION, 0.05)
    v = list(normal_matrix(1, seed=9)[0])
    assert AnomalyScorer(a.bundle, 0.05).score(v).decision == AnomalyScorer(b.bundle, 0.05).score(v).decision


@pytest.mark.parametrize("X,msg", [(normal_matrix(50), "not enough"), (np.full((200, 11), np.nan), "invalid"),
                                   (np.zeros((200, 5)), "wrong shape")])
def test_bad_training_data_rejected(X, msg):
    with pytest.raises(TrainingError, match=msg):
        train_model(X, FEATURE_NAMES, FEATURE_SET_VERSION, 0.05)


def test_baseline_collector_quality_and_save(tmp_path):
    c = BaselineCollector()
    c.add_network([1.0] * 11)
    assert c.stats()["samples"] == 0                       # ignored while not collecting
    c.start(100.0)
    for row in normal_matrix(30):
        c.add_network(list(row))
    c.add_device(A, [1.0] * len(DEVICE_FEATURE_NAMES))
    c.stop(200.0)
    assert "at least 120" in c.quality_problems(120)[0]
    assert c.quality_problems(10) == []
    path = c.save(tmp_path, "t")
    with np.load(path, allow_pickle=False) as z:           # loadable without pickle
        assert z["net"].shape == (30, 11) and any(k.startswith("dev_") for k in z.files)
    c2 = BaselineCollector()
    c2.start(0)
    for _ in range(200):
        c2.add_network([5.0] * 11)
    assert any("no variation" in p for p in c2.quality_problems(120))


def test_baseline_contamination_warnings_and_exclusion():
    c = BaselineCollector()
    c.start(1000.0)
    for idx, row in enumerate(normal_matrix(150)):
        c.add_network(list(row), ts=1000.0 + idx)
    c.record_alert(1050.0, "HIGH", "DOS", "SYN flood detected")
    st = c.stats()
    assert st["health"] == "CONTAMINATED" and st["flagged_windows"] >= 1 and st["alert_count"] == 1
    warns = c.live_warnings(120)
    assert any(w["level"] == "CRITICAL" and "Attack/suspicious" in w["title"] for w in warns)
    clean, excluded = c.clean_network_array(exclude_flagged=True)
    assert excluded >= 1 and len(clean) + excluded == 150
    summary = c.feature_summary()
    assert len(summary) == 11 and summary[0]["mean"] is not None


@pytest.fixture
def reg(tmp_path):
    db = Database(tmp_path / "m.db")
    db.migrate()
    yield ModelRegistry(db, tmp_path / "models"), db
    db.close()


def test_registry_roundtrip_activation_and_replacement(reg):
    r, db = reg
    res1 = train_model(normal_matrix(300), FEATURE_NAMES, FEATURE_SET_VERSION, 0.05)
    id1 = r.save(res1)
    b = r.load_active()
    v = list(normal_matrix(1, seed=4)[0])
    assert AnomalyScorer(b, 0.05).score(v).decision == AnomalyScorer(res1.bundle, 0.05).score(v).decision
    res2 = train_model(normal_matrix(300, seed=2), FEATURE_NAMES, FEATURE_SET_VERSION, 0.05)
    res2.bundle.version = "second"
    id2 = r.save(res2)
    active = db.query("SELECT model_id FROM model_profiles WHERE is_active=1")
    assert [x[0] for x in active] == [id2] and id1 != id2 and len(r.list_models()) == 2


def test_tampered_model_refused(reg):
    r, db = reg
    r.save(train_model(normal_matrix(300), FEATURE_NAMES, FEATURE_SET_VERSION, 0.05))
    path = next(r.dir.glob("*.joblib"))
    path.write_bytes(path.read_bytes() + b"x")
    with pytest.raises(ModelLoadError, match="integrity"):
        r.load_active()


def test_missing_and_escaping_paths_refused(reg):
    r, db = reg
    r.save(train_model(normal_matrix(300), FEATURE_NAMES, FEATURE_SET_VERSION, 0.05))
    next(r.dir.glob("*.joblib")).unlink()
    with pytest.raises(ModelLoadError, match="missing"):
        r.load_active()
    db.execute("UPDATE model_profiles SET model_path='../../etc/passwd'")
    with pytest.raises(ModelLoadError, match="outside"):
        r.load_active()


def test_no_active_model_returns_none(reg):
    assert reg[0].load_active() is None


def test_anomaly_event_is_low_severity_explained_and_not_accusatory():
    res = train_model(normal_matrix(300), FEATURE_NAMES, FEATURE_SET_VERSION, 0.05)
    s = AnomalyScorer(res.bundle, 0.05).score([5000, 3e5, 60, 5, 5, 0, 0, 0.99, 0, 0.9, 0.99])
    e = anomaly_event(1000.0, s, res.bundle, 0.05)
    assert e.method == "ML" and e.severity.value == "LOW" and "not proof" in e.description
    assert e.evidence["top_deviations"] and e.evidence["model_version"] == res.bundle.version
