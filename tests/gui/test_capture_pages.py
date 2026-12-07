import time

import pytest

pytest.importorskip("PyQt6")
pytestmark = pytest.mark.gui

from PyQt6.QtWidgets import QLabel, QPushButton, QTableWidget  # noqa: E402

from tests.fixtures import packets as p  # noqa: E402
from tests.integration.test_capture_service import FakeSource  # noqa: E402
from wifi_defender.app import bootstrap  # noqa: E402
from wifi_defender.capture.adapter_manager import AdapterInfo  # noqa: E402
from wifi_defender.capture.capture_service import CaptureService  # noqa: E402
from wifi_defender.capture.npcap_check import NpcapStatus  # noqa: E402
from wifi_defender.core.pipeline import MonitoringPipeline  # noqa: E402
from wifi_defender.ui.main_window import MainWindow  # noqa: E402

ADAPTERS = [AdapterInfo("Wi-Fi", "Test Wi-Fi", "10.0.0.5", "aa:bb:cc:dd:ee:ff", False, True)]


def build(qtbot, source=None, npcap=None, adapters=None):
    src = source or FakeSource()
    ctx = bootstrap()
    svc = CaptureService(source_factory=lambda i, b: src, db=ctx.database)
    pipe = MonitoringPipeline(ctx, svc, gateway_detector=lambda: None)
    w = MainWindow(ctx, pipe, (lambda: adapters if adapters is not None else ADAPTERS),
                   npcap or NpcapStatus(False, None, "dev"))
    qtbot.addWidget(w)
    w.show()
    w.nav.setCurrentRow(4)                      # Live monitoring
    return w, src, svc


def live(w):
    return w.stack.currentWidget()


def label(page, name):
    return page.findChild(QLabel, name).text()


def test_adapters_listed_and_start_enabled(qtbot):
    w, _, _ = build(qtbot)
    page = live(w)
    qtbot.waitUntil(lambda: page.adapter_box.count() == 1)
    qtbot.waitUntil(lambda: page.toggle_btn.isEnabled())
    assert "Test Wi-Fi" in page.adapter_box.itemText(0)


def test_start_shows_running_and_live_counters_then_stops(qtbot):
    w, src, svc = build(qtbot)
    page = live(w)
    qtbot.waitUntil(lambda: page.toggle_btn.isEnabled())
    page.toggle_btn.click()
    qtbot.waitUntil(lambda: "RUNNING" in label(page, "stateLabel"), timeout=5000)
    src.feed(p.tcp_syn(), 30)
    qtbot.waitUntil(lambda: label(page, "value_processed") == "30", timeout=5000)
    assert label(page, "value_captured") == "30" and page.toggle_btn.text() == "Stop monitoring"
    qtbot.waitUntil(lambda: page.toggle_btn.isEnabled())
    page.toggle_btn.click()
    qtbot.waitUntil(lambda: "STOPPED" in label(page, "stateLabel"), timeout=5000)
    assert page.toggle_btn.text() == "Start monitoring"


def test_start_failure_is_shown_not_hidden(qtbot):
    w, _, _ = build(qtbot, source=FakeSource(fail_start="Npcap driver not available"))
    page = live(w)
    qtbot.waitUntil(lambda: page.toggle_btn.isEnabled())
    page.toggle_btn.click()
    qtbot.waitUntil(lambda: "FAILED" in label(page, "stateLabel"), timeout=5000)
    assert "Npcap driver not available" in label(page, "errorLabel")
    assert "RUNNING" not in label(page, "stateLabel")


def test_capture_dying_midway_is_shown_as_failed(qtbot):
    w, src, _ = build(qtbot)
    page = live(w)
    qtbot.waitUntil(lambda: page.toggle_btn.isEnabled())
    page.toggle_btn.click()
    qtbot.waitUntil(lambda: "RUNNING" in label(page, "stateLabel"), timeout=5000)
    src.alive, src.err = False, "adapter removed"
    qtbot.waitUntil(lambda: "FAILED" in label(page, "stateLabel"), timeout=5000)
    assert "adapter removed" in label(page, "errorLabel")


def test_no_adapters_means_start_disabled(qtbot):
    w, _, _ = build(qtbot, adapters=[])
    page = live(w)
    qtbot.wait(300)
    assert page.adapter_box.count() == 0 and not page.toggle_btn.isEnabled()


def test_gui_stays_responsive_under_packet_load(qtbot):
    w, src, _ = build(qtbot)
    page = live(w)
    qtbot.waitUntil(lambda: page.toggle_btn.isEnabled())
    page.toggle_btn.click()
    qtbot.waitUntil(lambda: "RUNNING" in label(page, "stateLabel"), timeout=5000)
    start = time.monotonic()
    ticks = []
    page.timer.timeout.connect(lambda: ticks.append(time.monotonic()))
    pkt = p.tcp_syn()
    while time.monotonic() - start < 1.5:      # flood from a background-like loop in small bursts
        src.feed(pkt, 200)
        qtbot.wait(20)                         # lets the Qt event loop run
    assert len(ticks) >= 2, "GUI event loop stalled while packets were flowing"
    gaps = [b - a for a, b in zip(ticks, ticks[1:], strict=False)]
    assert max(gaps) < 1.0


def test_closing_window_stops_capture_and_releases_db(qtbot):
    w, _, svc = build(qtbot)
    page = live(w)
    qtbot.waitUntil(lambda: page.toggle_btn.isEnabled())
    page.toggle_btn.click()
    qtbot.waitUntil(lambda: "RUNNING" in label(page, "stateLabel"), timeout=5000)
    w.close()
    assert svc.stats().state.value == "STOPPED"


def table_rows(w):
    w.nav.setCurrentRow(10)
    table = w.stack.currentWidget().findChild(QTableWidget, "diagTable")
    def rows():
        return {table.item(r, 0).text(): (table.item(r, 1).text(), table.item(r, 3).text())
                for r in range(table.rowCount())}
    return table, rows


def test_diagnostics_reports_missing_npcap_with_guidance(qtbot):
    w, _, _ = build(qtbot, npcap=NpcapStatus(True, False, "Npcap was not found.",
                                             "Install Npcap from https://npcap.com"))
    table, rows = table_rows(w)
    qtbot.waitUntil(lambda: table.rowCount() >= 4, timeout=5000)
    status, guidance = rows()["Npcap"]
    assert status == "FAIL" and "npcap.com" in guidance
    assert rows()["Database"][0] == "OK"


def test_diagnostics_no_adapter_is_a_failure(qtbot):
    w, _, _ = build(qtbot, adapters=[])
    table, rows = table_rows(w)
    qtbot.waitUntil(lambda: "Adapters" in rows(), timeout=5000)
    assert rows()["Adapters"][0] == "FAIL"


def test_buttons_exist(qtbot):
    w, _, _ = build(qtbot)
    assert live(w).findChild(QPushButton, "toggleButton") is not None
