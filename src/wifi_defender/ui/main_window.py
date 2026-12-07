"""Main window: navigation, pages, tray notifications, demo mode."""

from __future__ import annotations

import sys
from collections.abc import Callable
from dataclasses import replace

from PyQt6.QtCore import QCoreApplication, QTimer
from PyQt6.QtWidgets import (
    QApplication,
    QFrame,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QMainWindow,
    QStackedWidget,
    QStyle,
    QSystemTrayIcon,
    QVBoxLayout,
    QWidget,
)

from .. import __version__
from ..alerts.notifications import should_notify
from ..app import AppContext
from ..capture.adapter_manager import AdapterInfo
from ..capture.capture_service import CaptureService
from ..capture.npcap_check import NpcapStatus
from ..core import paths
from ..core.pipeline import MonitoringPipeline
from .access_control_page import AccessControlPage
from .alerts_page import AlertsPage
from .dashboard import DashboardPage
from .devices_page import DeviceDetailWidget, DevicesPage
from .diagnostics_page import DiagnosticsPage
from .first_run import FirstRunDialog
from .history_page import HistoryPage
from .live_monitoring import LiveMonitoringPage
from .main_notice import VISIBILITY_NOTICE
from .ml_page import MlPage
from .settings_page import SettingsPage
from .theme import APP_STYLESHEET
from .trust_page import TrustPage
from .widgets import EventBridge

SCREENS = ["Dashboard", "Devices", "Device details", "Alerts / incidents", "Live monitoring", "History and reports",
           "Trust management", "Network access control", "Machine learning", "Settings", "Diagnostics"]
__all__ = ["SCREENS", "VISIBILITY_NOTICE", "MainWindow", "run_gui"]


class MainWindow(QMainWindow):
    def __init__(self, ctx: AppContext, pipeline: MonitoringPipeline | None = None,
                 adapters_provider: Callable[[], list[AdapterInfo]] | None = None,
                 npcap: NpcapStatus | None = None, demo: bool = False, refresh_ms: int = 1000) -> None:
        super().__init__()
        self.ctx, self.demo = ctx, demo
        self.p = pipeline or MonitoringPipeline(ctx)
        self.setWindowTitle(f"Wi-Fi Defender {__version__}" + ("  [DEMO - simulated traffic]" if demo else ""))
        self.resize(1280, 800)
        self.setStyleSheet(APP_STYLESHEET)
        self.notifications: list[str] = []
        self.pages: dict[str, QWidget] = {}
        self.nav = QListWidget()
        self.nav.setObjectName("navigation")
        self.stack = QStackedWidget()
        self.devices = DevicesPage(self.p)
        self.detail = DeviceDetailWidget(self.p)
        self.trust = TrustPage(self.p)
        factory: dict[str, Callable[[], QWidget]] = {
            "Dashboard": lambda: DashboardPage(self.p, demo), "Devices": lambda: self.devices,
            "Device details": lambda: self.detail, "Alerts / incidents": lambda: AlertsPage(self.p),
            "Live monitoring": lambda: LiveMonitoringPage(self.p, adapters_provider),
            "History and reports": lambda: HistoryPage(self.p), "Trust management": lambda: self.trust,
            "Network access control": lambda: AccessControlPage(self.p), "Machine learning": lambda: MlPage(self.p),
            "Settings": lambda: SettingsPage(self.p),
            "Diagnostics": lambda: DiagnosticsPage(ctx, adapters_provider, npcap)}
        for title in SCREENS:
            self.nav.addItem(title)
            page = factory[title]()
            self.pages[title] = page
            self.stack.addWidget(page)
        self.devices.open_device.connect(self.open_device)
        self.trust.open_device.connect(self.open_device)
        self.nav.currentRowChanged.connect(self._nav_changed)
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(225)
        s_lay = QVBoxLayout(sidebar)
        s_lay.setContentsMargins(12, 16, 12, 12)
        s_lay.setSpacing(4)
        brand = QLabel("Wi-Fi Defender")
        brand.setObjectName("brandTitle")
        sub = QLabel(f"v{__version__}" + (" · DEMO" if demo else " · SECURITY CONSOLE"))
        sub.setObjectName("brandSubtitle")
        s_lay.addWidget(brand)
        s_lay.addWidget(sub)
        s_lay.addSpacing(8)
        s_lay.addWidget(self.nav, 1)

        content = QWidget()
        c_lay = QVBoxLayout(content)
        c_lay.setContentsMargins(18, 14, 18, 14)
        c_lay.addWidget(self.stack, 1)

        root = QWidget()
        row = QHBoxLayout(root)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(0)
        row.addWidget(sidebar)
        row.addWidget(content, 1)
        self.setCentralWidget(root)
        self.statusBar().showMessage("Monitoring: stopped")
        self.nav.setCurrentRow(0)
        self.bridge = EventBridge()
        self.bridge.event.connect(self._on_event)
        self.p.alerts.add_listener(lambda row_, kind: self.bridge.event.emit(row_, kind))
        self.tray: QSystemTrayIcon | None = None
        if QSystemTrayIcon.isSystemTrayAvailable():
            self.tray = QSystemTrayIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_ComputerIcon), self)
            self.tray.show()
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh_current)
        self.timer.start(refresh_ms)
        self.p.start_background()

    def _nav_changed(self, row: int) -> None:
        self.stack.setCurrentIndex(row)
        self.refresh_current()

    def refresh_current(self) -> None:
        page = self.stack.currentWidget()
        if page is not None and hasattr(page, "refresh") and page is not self.pages.get("Live monitoring"):
            page.refresh()

    def open_device(self, device_id: str) -> None:
        self.detail.set_device(device_id)
        self.nav.setCurrentRow(SCREENS.index("Device details"))

    def _on_event(self, row: dict, kind: str) -> None:
        if not row:
            return
        if should_notify(row.get("severity", "INFORMATIONAL"), row.get("category", ""), self.p.settings):
            msg = f"[{row['severity']}] {row['description'][:200]}"
            self.notifications.append(msg)
            if self.tray is not None:
                try:
                    self.tray.showMessage("Wi-Fi Defender", msg, QSystemTrayIcon.MessageIcon.Warning, 8000)
                except Exception:
                    pass      # a failing pop-up must never affect monitoring
        self.refresh_current()

    def closeEvent(self, event) -> None:  # type: ignore[no-untyped-def]
        self.timer.stop()
        self.p.shutdown()        # stop capture and workers, flush data (FR-106)
        self.ctx.close()
        super().closeEvent(event)


def run_gui(ctx: AppContext, demo: bool = False) -> int:
    app: QCoreApplication = QApplication.instance() or QApplication(sys.argv)
    pipeline: MonitoringPipeline | None = None
    provider = None
    if demo:
        from ..tools.scenarios import GW_IP, ME_IP, ME_MAC
        from ..tools.simulator import SimulatedSource
        cap = CaptureService(source_factory=lambda i, b: SimulatedSource(), normalizer=lambda r: r, db=ctx.database)
        pipeline = MonitoringPipeline(ctx, cap)
        pipeline.settings.gateway_ip = GW_IP
        pipeline.engine.configure(pipeline._effective())

        def provider() -> list[AdapterInfo]:
            return [AdapterInfo("SIMULATOR", "Simulated traffic (demo)", ME_IP, ME_MAC, False, False)]
    if not ctx.settings.first_run_done and not demo:
        dlg = FirstRunDialog()
        if dlg.exec() != FirstRunDialog.DialogCode.Accepted:
            return 0
        s = replace(ctx.settings, first_run_done=True)
        s.save(paths.settings_path())
        ctx.settings = s
    window = MainWindow(ctx, pipeline, provider, demo=demo)
    window.show()
    return app.exec()
