import json
import time

import pytest

pytest.importorskip("PyQt6")
pytestmark = pytest.mark.gui

from PyQt6.QtWidgets import QLabel, QPushButton, QTableWidget  # noqa: E402

from tests.integration.test_capture_service import FakeSource  # noqa: E402
from wifi_defender.app import bootstrap  # noqa: E402
from wifi_defender.capture.capture_service import CaptureService  # noqa: E402
from wifi_defender.core import paths  # noqa: E402
from wifi_defender.core.config import Settings  # noqa: E402
from wifi_defender.core.pipeline import MonitoringPipeline  # noqa: E402
from wifi_defender.network_control.capability_models import ControllerClient  # noqa: E402
from wifi_defender.tools import scenarios as sc  # noqa: E402
from wifi_defender.tools.simulator import SimulatedSource  # noqa: E402
from wifi_defender.ui.first_run import FirstRunDialog  # noqa: E402
from wifi_defender.ui.main_window import SCREENS, MainWindow  # noqa: E402
from wifi_defender.ui.widgets import UiHooks  # noqa: E402

T0 = 1_700_000_000.0


@pytest.fixture(autouse=True)
def auto_dialogs(monkeypatch):
    monkeypatch.setattr(UiHooks, "confirm", staticmethod(lambda *a, **k: True))
    monkeypatch.setattr(UiHooks, "ask_text", staticmethod(lambda *a, **k: "tester"))
    monkeypatch.setattr(UiHooks, "info", staticmethod(lambda *a, **k: None))
    monkeypatch.setattr(UiHooks, "warn", staticmethod(lambda *a, **k: None))


def build(qtbot, connector="none", feed=True):
    ctx = bootstrap()
    ctx.settings.connector = connector
    ctx.settings.gateway_ip = sc.GW_IP
    pipe = MonitoringPipeline(ctx, CaptureService(source_factory=lambda i, b: FakeSource(), normalizer=lambda r: r),
                              gateway_detector=lambda: sc.GW_IP)
    if feed:
        for r in sc.normal_traffic(T0, 30, seed=1):
            pipe.on_packet(r)
    w = MainWindow(ctx, pipe, lambda: [])
    qtbot.addWidget(w)
    w.show()
    return w, pipe


def go(w, title):
    w.nav.setCurrentRow(SCREENS.index(title))
    return w.stack.currentWidget()


def cell(table, row, col):
    return table.item(row, col).text()


def test_devices_page_lists_observed_devices_with_honest_scope(qtbot):
    w, p = build(qtbot)
    page = go(w, "Devices")
    page.refresh()
    assert page.table.rowCount() >= 2
    assert "OBSERVED BY THIS COMPUTER" in page.scope.text()
    page.search.setText(sc.GW_MAC)
    assert page.table.rowCount() == 1 and sc.GW_MAC in cell(page.table, 0, 5)
    page.search.setText("")
    page.trust.setCurrentText("TRUSTED")
    assert page.table.rowCount() == 0                           # nothing approved yet


def test_trust_workflow_through_the_ui_with_audit_and_no_enforcement_change(qtbot):
    w, p = build(qtbot)
    page = go(w, "Devices")
    page.refresh()
    page.search.setText(sc.LAPTOP_MAC)
    p.on_packet(sc._ip(T0 + 40, sc.LAPTOP_IP, "8.8.8.8", sc.LAPTOP_MAC, sc.GW_MAC))
    page.refresh()
    page.table.selectRow(0)
    page._open()
    d = w.detail
    assert w.stack.currentWidget() is d and sc.LAPTOP_MAC in d.header.text() and "Trust: UNKNOWN" in d.header.text()
    d.b_approve.click()
    assert "Trust: TRUSTED" in d.header.text() and d.trust_hist.rowCount() == 1 and cell(d.trust_hist, 0, 3) == "tester"
    assert d.b_revoke.isEnabled()
    d.b_revoke.click()
    d.b_untrust.click()
    assert "Trust: UNTRUSTED" in d.header.text() and "Enforcement: NONE" in d.header.text()      # trust != blocked
    assert d.trust_hist.rowCount() == 3


def test_needs_review_banner_and_clear(qtbot):
    w, p = build(qtbot, feed=False)
    p.inventory.observe("DHCP", mac="00:11:22:33:44:55", hostname="Phone")
    did, _ = p.inventory.observe("DHCP", mac="02:aa:bb:cc:dd:ee", hostname="Phone")
    d = go(w, "Device details")
    d.set_device(did)
    assert "NEEDS REVIEW" in d.review_banner.text() and "NOT merged" in d.review_banner.text()
    d.b_clear.click()
    assert d.review_banner.text() == ""


def test_network_actions_unavailable_without_connector_but_manual_assistant_works(qtbot):
    w, p = build(qtbot)
    did = p.inventory.find_device(mac=sc.GW_MAC)
    d = go(w, "Device details")
    d.set_device(did)
    assert not d.b_block.isEnabled() and not d.b_disc.isEnabled()
    assert "No router/controller connector" in d.access_note.text()
    assert sc.GW_MAC in d.manual.toPlainText() and "randomised" in d.manual.toPlainText()
    d.b_manual.click()
    assert d.act_hist.rowCount() == 1 and cell(d.act_hist, 0, 3) == "UNKNOWN" and "NOT verified" in cell(d.act_hist, 0, 4)
    assert "Enforcement: UNKNOWN" in d.header.text() and "Enforcement: BLOCKED" not in d.header.text()


def test_block_via_mock_router_shows_blocked_only_after_confirmation(qtbot):
    w, p = build(qtbot, connector="mock", feed=False)
    p.controller.connector.clients = [ControllerClient("c1", sc.LAPTOP_MAC, sc.LAPTOP_IP, "laptop", True)]
    p.controller.sync()
    did = p.inventory.find_device(mac=sc.LAPTOP_MAC)
    d = go(w, "Device details")
    d.set_device(did)
    assert d.b_block.isEnabled()
    d.b_block.click()
    assert "Enforcement: BLOCKED" in d.header.text() and cell(d.act_hist, 0, 3) == "SUCCEEDED"
    p.controller.connector.mode = "fail"
    d.b_unblock.click()
    assert "Enforcement: BLOCKED" in d.header.text() and cell(d.act_hist, 0, 3) == "FAILED"     # failure never looks like success
    page = go(w, "Network access control")
    assert "MOCK" in page.mock_banner.text() and page.history.rowCount() == 2


def test_access_control_page_states_tiers_and_no_connector(qtbot):
    w, _ = build(qtbot)
    page = go(w, "Network access control")
    assert "ANY router" in page.tiers.text() and "No router connector configured" in page.status.text()
    assert not page.sync_btn.isEnabled()
    assert all("Not supported" in cell(page.caps, r, 1) for r in range(page.caps.rowCount()))


def test_alert_lifecycle_in_ui(qtbot):
    w, p = build(qtbot)
    p.on_packet(sc._arp(T0 + 31, sc.GW_IP, sc.GW_MAC))
    for r in sc.arp_spoof(T0 + 32):
        p.on_packet(r)
    page = go(w, "Alerts / incidents")
    page.cat.setCurrentText("ARP")
    assert page.table.rowCount() == 1
    page.table.selectRow(0)
    txt = page.detail.toPlainText()
    assert "WHAT HAPPENED" in txt and "Possible ARP spoofing" in txt and "LIMITATIONS" in txt and "previous_mac" in txt
    page.buttons["ACKNOWLEDGED"].click()
    page.status.setCurrentText("All statuses")
    page.table.selectRow(0)
    assert cell(page.table, 0, 6) == "ACKNOWLEDGED" and "tester" in page.detail.toPlainText()
    page.note_btn.click()
    assert "tester" in page.p.alerts.search(categories=["ARP"])[0]["admin_notes"]
    page.buttons["FALSE_POSITIVE"].click()
    page.status.setCurrentText("Open (New/Ack/Investigating)")
    assert page.table.rowCount() == 0                              # resolved items leave the open list


def test_history_exports(qtbot, tmp_path):
    w, p = build(qtbot)
    for r in sc.syn_flood(T0 + 40):
        p.on_packet(r)
    page = go(w, "History and reports")
    page.refresh()
    assert page.table.rowCount() >= 1
    assert page.export_events_to(tmp_path / "e.csv") >= 1 and (tmp_path / "e.csv").read_text(encoding="utf-8-sig").startswith("event_id")
    assert page.export_devices_to(tmp_path / "d.csv") >= 2
    page.export_actions_to(tmp_path / "a.csv")
    n = page.export_report_to(tmp_path / "r.html")
    html = (tmp_path / "r.html").read_text(encoding="utf-8")
    assert n >= 1 and "DoS-like" in html and "Coverage" in html and "Filters:" in html
    page.cat.setCurrentText("ARP")
    page.refresh()
    assert page.table.rowCount() == 0


def test_trust_page_review_queue(qtbot):
    w, p = build(qtbot)
    page = go(w, "Trust management")
    n = page.table.rowCount()
    assert n >= 2
    page.table.selectRow(0)
    assert "not proof" in page.evidence.toPlainText()
    page.b_approve.click()
    assert page.table.rowCount() == n - 1
    page.show_trusted.setChecked(True)
    assert page.table.rowCount() == n


def test_ml_page_baseline_train_and_status(qtbot, tmp_path):
    w, p = build(qtbot, feed=False)
    p.registry.dir = tmp_path / "models"
    p.registry.dir.mkdir()
    page = go(w, "Machine learning")
    page.b_start.click()
    assert "COLLECTING" in page.status.text()
    for r in sc.normal_traffic(T0, 300, seed=2):
        p.on_packet(r)
    p.aggregator.flush(T0 + 400)
    page.b_train.click()
    qtbot.waitUntil(lambda: "Trained on" in page.result.toPlainText() or "did not complete" in page.result.toPlainText(), timeout=20000)
    assert "Trained on" in page.result.toPlainText()
    page.refresh()
    assert "ACTIVE" in page.status.text() and "scikit-learn" in page.status.text() and page.models.rowCount() >= 1
    assert page.feature_table.rowCount() == 11
    assert "HEALTH" in page.health_badge.text() or "BASELINE" in page.health_badge.text()


def test_ml_page_failed_training_keeps_state_and_says_why(qtbot):
    w, p = build(qtbot, feed=False)
    page = go(w, "Machine learning")
    page.b_train.click()
    qtbot.waitUntil(lambda: "did not complete" in page.result.toPlainText(), timeout=10000)
    assert "unchanged" in page.result.toPlainText() and "not active" in page.status.text()


def test_settings_validation_and_save_roundtrip(qtbot):
    w, p = build(qtbot)
    page = go(w, "Settings")
    page.widgets["gateway_ip"].setText("not-an-ip")
    assert not page.save() and "NOT saved" in page.msg.text() and "gateway_ip" in page.msg.text()
    page.widgets["gateway_ip"].setText("192.168.1.1")
    page.widgets["dos_pps_threshold"].setValue(777)
    page.widgets["trusted_ips"].setText("192.168.1.5, 192.168.1.6")
    page.widgets["connector"].setCurrentText("mock")
    assert page.save() and "saved" in page.msg.text()
    saved = json.loads(paths.settings_path().read_text())
    assert saved["dos_pps_threshold"] == 777 and saved["trusted_ips"] == ["192.168.1.5", "192.168.1.6"]
    assert p.controller.connector is not None and p.controller.connector.is_mock
    assert p.engine.detectors[2].settings.dos_pps_threshold == 777
    page.restore_defaults()
    assert page.widgets["dos_pps_threshold"].value() == Settings().dos_pps_threshold


def test_settings_backup_and_staged_restore(qtbot, tmp_path):
    w, p = build(qtbot)
    page = go(w, "Settings")
    assert page.backup_to(tmp_path / "b.db") and "verified" in page.msg.text()
    assert page.restore_from(tmp_path / "b.db") and "RESTART" in page.msg.text()
    (tmp_path / "bad.db").write_bytes(b"junk" * 500)
    assert not page.restore_from(tmp_path / "bad.db") and "Cannot restore" in page.msg.text()


def test_tray_notification_policy_and_failure_isolation(qtbot):
    w, p = build(qtbot)
    for r in sc.syn_flood(T0 + 50):
        p.on_packet(r)
    qtbot.waitUntil(lambda: any("DoS-like" in n for n in w.notifications), timeout=5000)
    n = len(w.notifications)
    p.settings.tray_notifications = False
    p.alerts.settings = p.settings
    for r in sc.icmp_flood(T0 + 60):
        p.on_packet(r)
    qtbot.wait(300)
    assert len(w.notifications) == n                                # pop-ups switched off
    if w.tray is not None:
        w.tray.showMessage = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("no tray"))
    p.settings.tray_notifications = True
    for r in sc.udp_flood(T0 + 70, 4000):
        p.on_packet(r)
    qtbot.wait(300)                                                 # no crash


def test_demo_mode_end_to_end_on_simulated_traffic(qtbot):
    ctx = bootstrap()
    cap = CaptureService(source_factory=lambda i, b: SimulatedSource(first_attack_after=0.3, attack_every=1.0),
                         normalizer=lambda r: r, db=ctx.database)
    p = MonitoringPipeline(ctx, cap)
    p.settings.gateway_ip = sc.GW_IP
    p.engine.configure(p._effective())
    w = MainWindow(ctx, p, lambda: [__import__("wifi_defender.capture.adapter_manager", fromlist=["x"]).AdapterInfo(
        "SIMULATOR", "Simulated traffic (demo)", sc.ME_IP, sc.ME_MAC, False, False)], demo=True)
    qtbot.addWidget(w)
    w.show()
    assert "DEMO" in w.windowTitle() and "SIMULATED" in w.pages["Dashboard"].banner.text()
    live = go(w, "Live monitoring")
    qtbot.waitUntil(lambda: live.toggle_btn.isEnabled(), timeout=5000)
    live.toggle_btn.click()
    qtbot.waitUntil(lambda: p.alerts.counts()["open_total"] >= 3, timeout=25000)
    assert any(e["category"] in ("DOS", "ARP", "DNS") for e in p.alerts.search())
    assert p.inventory.counts()["total"] >= 3
    dash = go(w, "Dashboard")
    dash.refresh()
    assert "RUNNING" in dash.labels["monitoring"].text() and "Open incidents" in dash.labels["incidents"].text()
    live.toggle_btn.click()
    qtbot.waitUntil(lambda: "STOPPED" in live.state_label.text(), timeout=8000)


def test_first_run_dialog_requires_acknowledgement(qtbot):
    dlg = FirstRunDialog()
    qtbot.addWidget(dlg)
    from PyQt6.QtWidgets import QDialogButtonBox
    ok = dlg.buttons.button(QDialogButtonBox.StandardButton.Ok)
    assert not ok.isEnabled()
    dlg.check.setChecked(True)
    assert ok.isEnabled()
    text = " ".join(lbl.text() for lbl in dlg.findChildren(QLabel))
    assert "Authorised use only" in text and "never stores" in text and "never attacks" in text


def test_every_screen_renders_and_refreshes_without_error(qtbot):
    w, p = build(qtbot)
    for title in SCREENS:
        page = go(w, title)
        if hasattr(page, "refresh"):
            page.refresh()
        assert page.findChildren(QLabel)
    assert w.findChildren(QTableWidget) and w.findChildren(QPushButton)
    time.sleep(0.05)
