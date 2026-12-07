import sqlite3

import pytest

from wifi_defender.capture.packet_normalizer import PacketRecord
from wifi_defender.discovery.device_discovery import ArpSweeper, SweepRefused
from wifi_defender.discovery.inventory_service import InventoryService, suggest_display_name
from wifi_defender.discovery.observation_service import ObservationService
from wifi_defender.discovery.oui import OuiTable, is_locally_administered, normalize_mac
from wifi_defender.storage.database import Database
from wifi_defender.trust.matching_policy import MatchingPolicy
from wifi_defender.trust.trust_service import TrustError, TrustService

M1, M2, M3 = "00:11:22:33:44:55", "00:11:22:33:44:66", "00:11:22:33:44:77"
RANDOM = "02:aa:bb:cc:dd:ee"      # locally administered bit set


@pytest.fixture
def db(tmp_path):
    d = Database(tmp_path / "t.db")
    d.migrate()
    yield d
    d.close()


@pytest.fixture
def inv(db):
    t = [1000.0]
    s = InventoryService(db, clock=lambda: t[0])
    s.t = t
    return s


def test_new_device_created_unknown_and_callback_fires(inv):
    got = []
    inv.on_new_device = lambda dev, src, ts: got.append((dev, src))
    did, created = inv.observe("ARP", mac=M1, ip="192.168.1.30")
    assert created and inv.get_device(did)["trust_status"] == "UNKNOWN"
    assert got and got[0][1] == "ARP" and got[0][0]["trust_status"] == "UNKNOWN"
    assert inv.get_device(did)["current_ip"] == "192.168.1.30"


def test_same_mac_is_same_device_even_if_ip_changes(inv):
    a, _ = inv.observe("ARP", mac=M1, ip="192.168.1.30")
    inv.t[0] += 120
    b, created = inv.observe("ARP", mac=M1, ip="192.168.1.31")
    assert a == b and not created
    assert inv.get_device(a)["current_ip"] == "192.168.1.31"
    obs = inv.observations(a)
    assert {o["observed_ip"] for o in obs} == {"192.168.1.30", "192.168.1.31"}      # change recorded
    ips = {i["identifier_value"] for i in inv.identifiers(a) if i["identifier_type"] == "IPV4"}
    assert ips == {"192.168.1.30", "192.168.1.31"}                                  # history kept


def test_ip_alone_is_never_an_identity(inv):
    assert inv.observe("PACKET", ip="192.168.1.50") is None
    assert inv.list_devices() == []


def test_same_ip_different_mac_makes_two_devices(inv):
    a, _ = inv.observe("ARP", mac=M1, ip="192.168.1.30")
    b, created = inv.observe("ARP", mac=M2, ip="192.168.1.30")
    assert a != b and created


def test_multicast_and_broadcast_macs_ignored(inv):
    assert inv.observe("PACKET", mac="ff:ff:ff:ff:ff:ff", ip="192.168.1.9") is None
    assert inv.observe("PACKET", mac="01:00:5e:00:00:01", ip="192.168.1.9") is None


def test_hostname_match_does_not_merge_but_flags_review(inv):
    a, _ = inv.observe("DHCP", mac=M1, hostname="Phone")
    b, created = inv.observe("DHCP", mac=RANDOM, hostname="Phone")
    d = inv.get_device(b)
    assert a != b and created and d["needs_review"] == 1 and "NOT merged" in d["notes"]
    assert d["identity_confidence"] == "LOW"


def test_randomised_mac_labelled_and_policy_can_refuse_match(db):
    s = InventoryService(db, policy=MatchingPolicy(allow_randomized_mac_match=False))
    a, _ = s.observe("ARP", mac=RANDOM, ip="192.168.1.8")
    s._cache.clear()
    b, created = s.observe("ARP", mac=RANDOM, ip="192.168.1.8")
    assert created and a != b                                    # strict policy: never auto-match


def test_controller_id_is_strongest_identity(inv):
    a, _ = inv.observe("CONTROLLER", mac=M1, controller_id="client-7", connected=True)
    b, created = inv.observe("CONTROLLER", mac=RANDOM, controller_id="client-7", connected=True)
    assert a == b and not created                                # same client despite new MAC
    d = inv.get_device(a)
    assert d["identity_confidence"] == "HIGH" and d["presence_state"] == "CONNECTED"


def test_writes_are_throttled(inv, db):
    inv.observe("PACKET", mac=M1, ip="192.168.1.30")
    n0 = db.query("SELECT COUNT(*) FROM device_observations")[0][0]
    for _ in range(1000):
        inv.observe("PACKET", mac=M1, ip="192.168.1.30")
    assert db.query("SELECT COUNT(*) FROM device_observations")[0][0] == n0


def test_self_device_is_policy_trusted_and_audited(db):
    s = InventoryService(db)
    s.self_macs = {M3}
    did, _ = s.observe("PACKET", mac=M3, ip="192.168.1.20")
    d = s.get_device(did)
    assert d["is_self"] == 1 and d["trust_status"] == "TRUSTED"
    h = TrustService(db).history(did)
    assert h[0]["decision_source"] == "POLICY" and h[0]["actor"] == "system"


def test_presence_states(inv):
    a, _ = inv.observe("CONTROLLER", mac=M1, controller_id="c1", connected=True)
    b, _ = inv.observe("ARP", mac=M2, ip="192.168.1.31")
    assert inv.get_device(b)["presence_state"] == "RECENTLY_SEEN"      # passive never says CONNECTED
    inv.t[0] += 200
    inv.refresh_presence()
    assert inv.get_device(a)["presence_state"] == "RECENTLY_SEEN"      # controller silent -> demoted
    inv.t[0] += 400
    inv.refresh_presence()
    assert inv.get_device(b)["presence_state"] == "OFFLINE"


def test_filters_and_counts(inv):
    inv.observe("ARP", mac=M1, ip="192.168.1.30", hostname="laptop")
    inv.observe("ARP", mac=M2, ip="192.168.1.31")
    assert len(inv.list_devices(text="laptop")) == 1
    assert len(inv.list_devices(text="192.168.1.31")) == 1
    assert inv.counts()["total"] == 2 and inv.counts()["UNKNOWN"] == 2


# ---- trust ----
def test_trust_lifecycle_audited_with_evidence(inv, db):
    tr = TrustService(db, clock=lambda: 2000.0)
    did, _ = inv.observe("ARP", mac=M1, ip="192.168.1.30")
    assert tr.approve(did, "francis", "my laptop")
    assert not tr.approve(did, "francis")                        # no-op, no duplicate history
    assert inv.get_device(did)["trust_status"] == "TRUSTED"
    tr.revoke(did, "francis")
    assert inv.get_device(did)["trust_status"] == "UNKNOWN"
    tr.mark_untrusted(did, "francis", "not mine")
    h = tr.history(did)
    assert [(x["previous_state"], x["new_state"]) for x in h] == [
        ("UNKNOWN", "UNTRUSTED"), ("TRUSTED", "UNKNOWN"), ("UNKNOWN", "TRUSTED")]
    row = db.query("SELECT identity_evidence_json FROM trust_history ORDER BY trust_event_id")[0]
    assert M1 in row[0]                                          # evidence recorded


def test_trust_requires_actor_and_valid_device(inv, db):
    tr = TrustService(db)
    did, _ = inv.observe("ARP", mac=M1)
    with pytest.raises(TrustError):
        tr.approve(did, "  ")
    with pytest.raises(TrustError):
        tr.approve("nope", "x")
    with pytest.raises(TrustError):
        tr.revoke(did, "x")                                      # not trusted -> cannot revoke


def test_trust_history_cannot_be_altered(inv, db):
    tr = TrustService(db)
    did, _ = inv.observe("ARP", mac=M1)
    tr.approve(did, "a")
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        db.execute("DELETE FROM trust_history")


def test_approved_device_is_recognised_on_return(inv, db):
    tr = TrustService(db)
    did, _ = inv.observe("ARP", mac=M1, ip="192.168.1.30")
    tr.approve(did, "a")
    inv._cache.clear()
    new_alerts = []
    inv.on_new_device = lambda *a: new_alerts.append(a)
    again, created = inv.observe("ARP", mac=M1, ip="192.168.1.77")
    assert again == did and not created and not new_alerts       # recognised, no new-device alert
    assert inv.get_device(did)["trust_status"] == "TRUSTED"


def test_clear_review(inv, db):
    inv.observe("DHCP", mac=M1, hostname="Phone")
    b, _ = inv.observe("DHCP", mac=RANDOM, hostname="Phone")
    TrustService(db).clear_review(b, "admin")
    assert inv.get_device(b)["needs_review"] == 0


# ---- observation service ----
def rec(**kw):
    base = dict(ts=1000.0, length=60, eth_src=None, eth_dst=None, proto="TCP")
    base.update(kw)
    return PacketRecord(**base)


def test_observation_service_labels_and_filters(inv):
    svc = ObservationService(inv, lambda: ["192.168.1.0/24"], lambda: "192.168.1.1")
    svc.on_packet(rec(proto="ARP", arp_psrc="192.168.1.1", arp_hwsrc="aa:aa:aa:aa:aa:01", arp_op=2))
    svc.on_packet(rec(eth_src=M1, ip_src="192.168.1.30", ip_dst="1.1.1.1"))
    svc.on_packet(rec(eth_src="aa:aa:aa:aa:aa:01", ip_src="192.168.1.99", ip_dst="1.1.1.1"))  # routed
    svc.on_packet(rec(eth_src="aa:aa:aa:aa:aa:01", ip_src="8.8.8.8", ip_dst="192.168.1.30"))   # internet
    macs = {d["current_mac"] for d in inv.list_devices()}
    assert macs == {"aa:aa:aa:aa:aa:01", M1}
    gw = [d for d in inv.list_devices() if d["current_mac"] == "aa:aa:aa:aa:aa:01"][0]
    assert gw["current_ip"] == "192.168.1.1" and gw["last_source"] in ("ARP", "PACKET")


def test_dhcp_gives_hostname(inv):
    from wifi_defender.capture.packet_normalizer import DhcpRecord
    svc = ObservationService(inv, lambda: ["192.168.1.0/24"], lambda: "192.168.1.1")
    svc.on_packet(rec(proto="UDP", dhcp=DhcpRecord(M2, "Janes-iPhone", "192.168.1.44", 3)))
    d = inv.list_devices()[0]
    assert d["current_hostname"] == "Janes-iPhone" and d["current_ip"] == "192.168.1.44"


# ---- sweep ----
def test_sweep_validates_scope():
    for bad in ("8.8.8.0/24", "10.0.0.0/8", "garbage", "2001:db8::/64"):
        with pytest.raises(SweepRefused):
            ArpSweeper.hosts(bad)
    assert len(ArpSweeper.hosts("192.168.1.0/24")) == 254


def test_sweep_records_replies_with_source_label(inv):
    sw = ArpSweeper(inv, sender=lambda ips, i, t: [("192.168.1.5", M1)] if "192.168.1.5" in ips else [],
                    delay=0)
    res = sw.sweep("192.168.1.0/24")
    assert res.probed == 254 and res.replies == 1
    assert inv.list_devices()[0]["last_source"] == "ARP_SWEEP"


def test_sweep_cancel(inv):
    import threading
    ev = threading.Event()
    ev.set()
    res = ArpSweeper(inv, sender=lambda *a: [], delay=0).sweep("192.168.1.0/24", cancel=ev)
    assert res.cancelled and res.probed == 0


# ---- oui ----
def test_oui_no_invented_names(tmp_path):
    assert OuiTable().lookup(M1) is None                          # nothing bundled
    f = tmp_path / "oui.csv"
    f.write_text("Registry,Assignment,Organization Name,Organization Address\nMA-L,001122,TestCorp,X\n")
    t = OuiTable.load(f)
    assert t.lookup(M1) == "TestCorp" and t.lookup(RANDOM) is None
    assert is_locally_administered(RANDOM) and not is_locally_administered(M1)
    assert normalize_mac("00-11-22-33-44-55") == M1 and normalize_mac("bad") is None


def test_suggest_display_name_and_rdns_recording(inv):
    assert suggest_display_name({"current_ip": "192.168.1.1", "current_mac": M1}, "192.168.1.1") == "Router / Gateway (192.168.1.1)"
    assert suggest_display_name({"current_ip": "192.168.1.50", "current_mac": RANDOM}) == "Private-MAC device (192.168.1.50)"
    assert suggest_display_name({"current_ip": "192.168.1.50", "current_mac": M1, "vendor_estimate": "Apple"}) == "Apple (192.168.1.50)"
    assert suggest_display_name({"current_hostname": "MacBook-Pro", "current_ip": "192.168.1.50"}) == "MacBook-Pro"
    did, _ = inv.observe("ARP", mac=M1, ip="192.168.1.50")
    inv.record_resolved_hostname(did, "Office-Printer", "RDNS")
    d = inv.get_device(did)
    assert d["current_hostname"] == "Office-Printer" and d["display_name"] == "Office-Printer"
    assert any(i["source"] == "RDNS" and i["identifier_value"] == "Office-Printer" for i in inv.identifiers(did))
