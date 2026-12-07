import threading
import time

import pytest

from tests.integration.test_capture_service import FakeSource, wait_for
from wifi_defender.app import bootstrap
from wifi_defender.capture.adapter_manager import AdapterInfo
from wifi_defender.capture.capture_service import CaptureService
from wifi_defender.core.config import Settings
from wifi_defender.core.pipeline import MonitoringPipeline
from wifi_defender.ml.trainer import TrainingError
from wifi_defender.network_control.capability_models import ActionType
from wifi_defender.tools import scenarios as sc
from wifi_defender.tools.evaluate import evaluate

T0 = 1_700_000_000.0


@pytest.fixture
def pipe(tmp_path):
    ctx = bootstrap()
    cap = CaptureService(source_factory=lambda i, b: FakeSource(), normalizer=lambda r: r, db=ctx.database)
    p = MonitoringPipeline(ctx, cap, gateway_detector=lambda: sc.GW_IP, models_dir=tmp_path / "models")
    p.settings.gateway_ip = sc.GW_IP
    p.engine.configure(p._effective())
    yield p
    p.shutdown()
    ctx.close()


def feed(p, records):
    for r in records:
        p.on_packet(r)


def events(p, **kw):
    p.alerts.flush()
    return p.alerts.search(**kw)


def test_normal_traffic_discovers_devices_without_false_alerts(pipe):
    feed(pipe, sc.normal_traffic(T0, 120, seed=1))
    macs = {d["current_mac"] for d in pipe.inventory.list_devices()}
    assert {sc.GW_MAC, sc.ME_MAC} <= macs
    rule_alerts = [e for e in events(pipe) if e["category"] != "NEW_DEVICE"]
    assert rule_alerts == []                                    # normal traffic -> no false detections
    new = events(pipe, categories=["NEW_DEVICE"])
    assert new and all(e["severity"] == "INFORMATIONAL" and "not mean malicious" in e["description"] for e in new)


def test_arp_spoof_detected_end_to_end_and_linked_to_device(pipe):
    feed(pipe, sc.normal_traffic(T0, 20, seed=1))
    pipe.on_packet(sc._arp(T0 + 19.9, sc.GW_IP, sc.GW_MAC))
    feed(pipe, sc.arp_spoof(T0 + 21))
    arp = events(pipe, categories=["ARP"])
    assert arp and arp[0]["rule_id"] == "ARP-001" and arp[0]["severity"] in ("HIGH", "CRITICAL")
    assert arp[0]["device_id"] is not None                      # linked to the attacker's observed device
    full = pipe.alerts.get(arp[0]["event_id"])
    assert "previous_mac" in full["evidence"][0]["evidence_json"] and full["limitations"]


def test_dns_spoof_and_flood_detected(pipe):
    feed(pipe, sc.normal_traffic(T0, 20, seed=1))
    feed(pipe, sc.dns_spoof(T0 + 25))
    assert any(e["rule_id"] == "DNS-001" for e in events(pipe, categories=["DNS"]))
    feed(pipe, sc.syn_flood(T0 + 30))
    assert any(e["rule_id"] == "DOS-002" for e in events(pipe, categories=["DOS"]))


def test_new_device_alert_deduped_and_approved_device_silent(pipe):
    pkt = sc._ip(T0, sc.LAPTOP_IP, "8.8.8.8", sc.LAPTOP_MAC, sc.GW_MAC)
    feed(pipe, [pkt] * 50)
    assert len(events(pipe, categories=["NEW_DEVICE"])) == 1
    did = pipe.inventory.find_device(mac=sc.LAPTOP_MAC)
    pipe.trust.approve(did, "francis", "my laptop")
    pipe.inventory._cache.clear()
    n = len(events(pipe, categories=["NEW_DEVICE"]))
    feed(pipe, [sc._ip(T0 + 100, sc.LAPTOP_IP, "8.8.8.8", sc.LAPTOP_MAC, sc.GW_MAC)])
    assert len(events(pipe, categories=["NEW_DEVICE"])) == n    # recognised, no new alert


def test_trusted_device_is_still_monitored(pipe):
    feed(pipe, sc.normal_traffic(T0, 20, seed=1))
    pipe.trust.approve(pipe.inventory.find_device(mac=sc.ME_MAC), "a")
    feed(pipe, sc.syn_flood(T0 + 25))
    assert any(e["rule_id"] == "DOS-002" for e in events(pipe))        # attacker is a separate (unknown) device


def test_a_failing_stage_does_not_stop_detection(pipe):
    pipe.observation.on_packet = lambda r: (_ for _ in ()).throw(RuntimeError("bug"))
    feed(pipe, sc.syn_flood(T0))
    assert pipe.stage_errors >= 1 and any(e["rule_id"] == "DOS-002" for e in events(pipe))


def test_ml_baseline_train_score_and_labelled_as_ml(pipe):
    with pytest.raises(TrainingError):
        pipe.train()                                             # nothing collected yet
    pipe.start_baseline()
    feed(pipe, sc.normal_traffic(T0, 600, seed=5))
    pipe.aggregator.flush(T0 + 700)
    st = pipe.ml_status()
    assert st["baseline"]["samples"] >= 500 and not st["scoring"]
    summary = pipe.train()
    assert summary["samples"] >= 500 and pipe.ml_status()["scoring"]
    assert pipe.ml_status()["backend"].startswith("scikit-learn")
    feed(pipe, sc.normal_traffic(T0 + 1000, 5, seed=9))
    feed(pipe, sc.udp_flood(T0 + 1010, 4000))
    pipe.aggregator.flush(T0 + 1100)
    ml = events(pipe, categories=["ANOMALY"])
    assert ml and ml[0]["detection_method"] == "ML" and ml[0]["severity"] == "LOW"
    assert any(e["detection_method"] == "RULE" and e["category"] == "DOS" for e in events(pipe))   # rules independent


def test_model_failure_does_not_stop_rules(pipe):
    pipe.start_baseline()
    feed(pipe, sc.normal_traffic(T0, 300, seed=5))
    pipe.train()
    pipe.scorer.score = lambda v: (_ for _ in ()).throw(RuntimeError("model broke"))
    feed(pipe, sc.udp_flood(T0 + 500, 4000))
    pipe.aggregator.flush(T0 + 600)
    assert any(e["rule_id"] == "DOS-001" for e in events(pipe)) and pipe.stage_errors >= 1


def test_models_persist_across_restart_and_tamper_is_reported(pipe, tmp_path):
    pipe.start_baseline()
    feed(pipe, sc.normal_traffic(T0, 300, seed=5))
    pipe.train()
    p2 = MonitoringPipeline(pipe.ctx, CaptureService(normalizer=lambda r: r), models_dir=tmp_path / "models")
    assert p2.scorer is not None and p2.model_error is None
    f = next((tmp_path / "models").glob("*network*.joblib"))
    f.write_bytes(f.read_bytes() + b"!")
    p3 = MonitoringPipeline(pipe.ctx, CaptureService(normalizer=lambda r: r), models_dir=tmp_path / "models")
    assert p3.scorer is None and "integrity" in p3.model_error


def test_active_scan_is_off_by_default(pipe):
    with pytest.raises(PermissionError):
        pipe.run_sweep("192.168.1.0/24")
    pipe.apply_settings(Settings(gateway_ip=sc.GW_IP, active_scan_enabled=True))
    pipe.sweeper.sender = lambda ips, i, t: []
    pipe.sweeper.delay = 0
    assert pipe.run_sweep("192.168.1.0/24").probed == 254


def test_apply_settings_validates_and_persists(pipe):
    from wifi_defender.core.exceptions import ConfigError
    with pytest.raises(ConfigError):
        pipe.apply_settings(Settings(dos_pps_threshold=-1))
    pipe.apply_settings(Settings(gateway_ip=sc.GW_IP, dos_pps_threshold=50))
    feed(pipe, [sc._ip(T0 + i / 1000, sc.ATT_IP, sc.ME_IP, sc.ATT_MAC, sc.ME_MAC) for i in range(60)])
    assert any(e["rule_id"] == "DOS-001" for e in events(pipe))


def test_capture_failure_becomes_a_visible_system_event(pipe):
    src = FakeSource()
    pipe.capture._source_factory = lambda i, b: src
    pipe.capture.start("eth0")
    src.alive, src.err = False, "adapter removed"
    pipe.tick(time.time())
    sysev = events(pipe, categories=["SYSTEM"])
    assert sysev and sysev[0]["severity"] == "HIGH" and "NOT active" in sysev[0]["description"]


def test_dropped_packets_surface_as_event(pipe):
    pipe.capture._dropped = 5
    pipe.tick(time.time())
    assert any(e["rule_id"] == "SYS-002" for e in events(pipe, categories=["SYSTEM"]))


def test_mock_router_end_to_end_block_only_after_confirmation(pipe):
    pipe.apply_settings(Settings(gateway_ip=sc.GW_IP, connector="mock"))
    from wifi_defender.network_control.capability_models import ControllerClient
    pipe.controller.connector.clients = [ControllerClient("c9", "3c:00:00:00:00:30", "192.168.1.30", "laptop", True)]
    assert pipe.controller.sync() == 1
    did = pipe.inventory.find_device(mac="3c:00:00:00:00:30")
    out = pipe.actions.request(did, ActionType.BLOCK, "francis", True)
    d = pipe.inventory.get_device(did)
    assert out.status.value == "SUCCEEDED" and d["enforcement_status"] == "BLOCKED" and d["trust_status"] == "UNKNOWN"


def test_activity_profile_persisted_per_device(pipe):
    feed(pipe, sc.normal_traffic(T0, 200, seed=1))
    pipe.aggregator.flush(T0 + 400)
    pipe.activity.flush_all()
    did = pipe.inventory.find_device(mac=sc.ME_MAC)
    rows = pipe.activity.series(did, "1970-01-01T00:00:00.000Z")
    assert rows and sum(r["packet_count"] for r in rows) > 1000 and rows[0]["packets_in"] + rows[0]["packets_out"] > 0


def test_threads_cleanly_stop(pipe):
    pipe.start_background()
    n = threading.active_count()
    pipe.shutdown()
    assert wait_for(lambda: threading.active_count() <= n - 1, 5)


def test_simulated_evaluation_meets_expectations_and_is_labelled():
    r = evaluate(repetitions=5, normal_seconds=600)
    assert "SIMULATED" in r["label"] and "not laboratory" in r["label"]
    for a in r["attacks"]:
        assert a["combined_rate"] >= 0.8, a
        assert a["median_delay_s"] is None or a["median_delay_s"] < 5
    assert r["normal"]["rule_alerts"] == 0


def test_adapter_self_macs_registered_as_this_computer(pipe):
    pipe.set_adapters([AdapterInfo("Wi-Fi", "Wi-Fi", "192.168.1.20", sc.ME_MAC.upper(), False, True)])
    feed(pipe, [sc._ip(T0, sc.ME_IP, "8.8.8.8", sc.ME_MAC, sc.GW_MAC)])
    d = pipe.inventory.get_device(pipe.inventory.find_device(mac=sc.ME_MAC))
    assert d["is_self"] == 1 and d["trust_status"] == "TRUSTED"
    assert not [e for e in events(pipe, categories=["NEW_DEVICE"]) if e["source"] == sc.ME_MAC]
