import sqlite3

import pytest

from wifi_defender.core.config import Settings
from wifi_defender.discovery.inventory_service import InventoryService
from wifi_defender.network_control.action_service import ActionRefused, ActionService
from wifi_defender.network_control.adapters.mock import MockConnector
from wifi_defender.network_control.base import RouterConnector
from wifi_defender.network_control.capability_models import (
    ActionType,
    Capability,
    ConnectionStatus,
    ControllerClient,
    UnsupportedOperation,
)
from wifi_defender.network_control.controller_manager import ControllerManager
from wifi_defender.storage.database import Database
from wifi_defender.trust.trust_service import TrustService

M1 = "00:11:22:33:44:55"
CLIENT = ControllerClient("c-1", M1, "192.168.1.30", "laptop", True)


@pytest.fixture
def env(tmp_path):
    db = Database(tmp_path / "n.db")
    db.migrate()
    inv = InventoryService(db)
    mock = MockConnector([CLIENT])
    db.execute("INSERT INTO router_integrations(controller_id, vendor, status, created_at) VALUES ('mock','MOCK','x','t')")
    svc = ActionService(db, inv, lambda: svc.conn, lambda: "mock")
    svc.conn = mock
    did, _ = inv.observe("CONTROLLER", mac=M1, ip="192.168.1.30", controller_id="c-1", connected=True)
    yield svc, db, inv, mock, did
    db.close()


def enf(inv, did):
    return inv.get_device(did)["enforcement_status"]


def statuses(db):
    return [r["status"] for r in db.query("SELECT status FROM network_action_status_log ORDER BY log_id")]


def test_block_confirmed_sets_blocked_and_audits(env):
    svc, db, inv, mock, did = env
    out = svc.request(did, ActionType.BLOCK, "francis", True)
    assert out.status.value == "SUCCEEDED" and enf(inv, did) == "BLOCKED" and "c-1" in mock.blocked
    assert statuses(db) == ["REQUESTED", "IN_PROGRESS", "SUCCEEDED"]
    h = svc.history(did)[0]
    assert h["requested_by"] == "francis" and h["status"] == "SUCCEEDED" and h["action"] == "BLOCK"


def test_block_without_confirmation_refused_and_nothing_sent(env):
    svc, db, inv, mock, did = env
    with pytest.raises(ActionRefused, match="confirmation"):
        svc.request(did, ActionType.BLOCK, "francis", False)
    assert not mock.blocked and enf(inv, did) == "NONE" and db.query("SELECT COUNT(*) FROM network_actions")[0][0] == 0


def test_unconfirmed_controller_never_shows_blocked(env):
    svc, db, inv, mock, did = env
    mock.mode = "unverified"
    out = svc.request(did, ActionType.BLOCK, "francis", True)
    assert out.status.value == "UNKNOWN" and enf(inv, did) == "UNKNOWN"      # accepted but not confirmed


def test_failure_is_failed_not_success(env):
    svc, db, inv, mock, did = env
    mock.mode = "fail"
    out = svc.request(did, ActionType.BLOCK, "francis", True)
    assert out.status.value == "FAILED" and enf(inv, did) == "FAILED" and "rejected" in out.details


def test_timeout_is_unknown_because_it_may_have_applied(env):
    svc, _, inv, mock, did = env
    mock.mode = "timeout"
    out = svc.request(did, ActionType.BLOCK, "francis", True)
    assert out.status.value == "UNKNOWN" and enf(inv, did) == "UNKNOWN"


def test_unblock_flow(env):
    svc, _, inv, mock, did = env
    svc.request(did, ActionType.BLOCK, "a", True)
    out = svc.request(did, ActionType.UNBLOCK, "a", True)
    assert out.status.value == "SUCCEEDED" and enf(inv, did) == "NONE" and not mock.blocked


def test_failed_unblock_keeps_blocked_state(env):
    svc, _, inv, mock, did = env
    svc.request(did, ActionType.BLOCK, "a", True)
    mock.mode = "fail"
    svc.request(did, ActionType.UNBLOCK, "a", True)
    assert enf(inv, did) == "BLOCKED"


def test_disconnect_is_not_a_persistent_block(env):
    svc, _, inv, mock, did = env
    out = svc.request(did, ActionType.DISCONNECT, "a", True)
    assert out.status.value == "SUCCEEDED" and enf(inv, did) == "NONE" and mock.disconnected == ["c-1"]


def test_unsupported_capability_refused_without_contacting_controller(env):
    svc, db, inv, mock, did = env
    mock.caps = frozenset({Capability.CLIENT_INVENTORY, Capability.DISCONNECT})
    with pytest.raises(ActionRefused, match="does not support 'BLOCK'"):
        svc.request(did, ActionType.BLOCK, "a", True)
    assert db.query("SELECT COUNT(*) FROM network_actions")[0][0] == 0 and enf(inv, did) == "NONE"


def test_no_connector_means_unavailable(env):
    svc, _, _, _, did = env
    svc.conn = None
    with pytest.raises(ActionRefused, match="No router"):
        svc.request(did, ActionType.BLOCK, "a", True)


def test_device_not_on_controller_cannot_be_targeted(env):
    svc, _, inv, mock, _ = env
    other, _ = inv.observe("ARP", mac="00:11:22:33:44:99", ip="192.168.1.99")
    with pytest.raises(ActionRefused, match="Manual Block Assistant"):
        svc.request(other, ActionType.BLOCK, "a", True)


def test_self_computer_cannot_be_blocked(env):
    svc, _, inv, _, _ = env
    inv.self_macs = {"00:11:22:33:44:88"}
    me, _ = inv.observe("PACKET", mac="00:11:22:33:44:88", ip="192.168.1.20")
    with pytest.raises(ActionRefused, match="running Wi-Fi Defender"):
        svc.request(me, ActionType.BLOCK, "a", True)


def test_trust_decision_alone_never_sets_blocked(env):
    svc, db, inv, _, did = env
    TrustService(db).mark_untrusted(did, "admin", "not mine")
    d = inv.get_device(did)
    assert d["trust_status"] == "UNTRUSTED" and d["enforcement_status"] == "NONE"


def test_manual_block_is_recorded_unverified_never_blocked(env):
    svc, db, inv, _, did = env
    text = svc.manual_instructions(did)
    assert M1 in text and "randomised" in text and "bypass" in text
    svc.record_manual_block(did, "francis", "done on router page")
    assert enf(inv, did) == "UNKNOWN"
    h = svc.history(did)[0]
    assert h["status"] == "UNKNOWN" and "NOT verified" in h["details"] and h["controller_id"] is None


def test_audit_is_append_only(env):
    svc, db, _, _, did = env
    svc.request(did, ActionType.BLOCK, "a", True)
    for stmt in ("UPDATE network_actions SET action='UNBLOCK'", "DELETE FROM network_action_status_log"):
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            db.execute(stmt)


def test_unexpected_connector_crash_is_unknown_not_success(env):
    svc, _, inv, mock, did = env
    mock.block_client = lambda cid: (_ for _ in ()).throw(RuntimeError("boom"))
    out = svc.request(did, ActionType.BLOCK, "a", True)
    assert out.status.value == "UNKNOWN" and enf(inv, did) == "UNKNOWN"


# ---- connector contract / manager ----
class Minimal(RouterConnector):
    def test_connection(self):
        return ConnectionStatus(True, "ok")

    def get_capabilities(self):
        return frozenset()


def test_default_connector_methods_report_unsupported():
    m = Minimal()
    for call in (m.get_clients, lambda: m.block_client("x"), lambda: m.disconnect_client("x"),
                 lambda: m.unblock_client("x"), lambda: m.get_action_status("x")):
        with pytest.raises(UnsupportedOperation):
            call()


def test_mock_is_always_labelled():
    m = MockConnector()
    assert m.is_mock and "MOCK" in m.name and "controls nothing real" in m.name


def test_manager_none_by_default_and_mock_on_request(tmp_path):
    db = Database(tmp_path / "c.db")
    db.migrate()
    mgr = ControllerManager(db, InventoryService(db))
    mgr.configure(Settings())
    s = mgr.status()
    assert not s.configured and "unavailable" in s.message and mgr.sync() == 0
    mgr.configure(Settings(connector="mock"))
    s = mgr.test()
    assert s.configured and s.is_mock and s.reachable and Capability.BLOCK in s.capabilities
    db.close()


def test_manager_sync_populates_inventory_and_marks_vanished_offline(tmp_path):
    db = Database(tmp_path / "c.db")
    db.migrate()
    inv = InventoryService(db)
    mock = MockConnector([CLIENT, ControllerClient("c-2", "00:11:22:33:44:66", "192.168.1.31", "phone", True)])
    mgr = ControllerManager(db, inv, mock_factory=lambda: mock)
    mgr.configure(Settings(connector="mock"))
    assert mgr.sync() == 2
    devs = inv.list_devices()
    assert {d["presence_state"] for d in devs} == {"CONNECTED"} and {d["last_source"] for d in devs} == {"CONTROLLER"}
    assert all(d["identity_confidence"] == "HIGH" for d in devs)
    mock.clients = [CLIENT]
    mgr.sync()
    states = {d["current_hostname"]: d["presence_state"] for d in inv.list_devices()}
    assert states == {"laptop": "CONNECTED", "phone": "OFFLINE"}
    mock.mode = "offline"
    assert mgr.sync() == 0 and mgr.status().last_error and mgr.status().reachable is False
    db.close()
