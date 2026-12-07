"""Network access control: tiers, capabilities, audit trail (SRS 4.8)."""

from __future__ import annotations

from PyQt6.QtWidgets import QComboBox, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget

from ..core.pipeline import MonitoringPipeline
from ..network_control.capability_models import Capability
from .background import run_in_background
from .theme import make_card, make_page_header
from .widgets import fill_table, make_table

TIERS = ("How this works with ANY router:\n"
         "  Tier 1 (always): passive monitoring and an optional active ARP scan from this computer.\n"
         "  Tier 2 (if a connector is configured): router client list and, only where the connector reports support, "
         "disconnect / block / unblock.\n"
         "  Tier 3 (always): Manual Block Assistant - tells you what to enter in your router's own admin page.\n"
         "A device is shown as BLOCKED only when a connector CONFIRMS it. No attack techniques are used.")


class AccessControlPage(QWidget):
    def __init__(self, p: MonitoringPipeline) -> None:
        super().__init__()
        self.p = p
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(10)
        lay.addWidget(make_page_header("Network access control", "Router-agnostic 3-tier access management and action audit trail"))
        tier_card, t_lay = make_card("ACCESS CONTROL TIERS")
        self.tiers = QLabel(TIERS)
        self.tiers.setWordWrap(True)
        t_lay.addWidget(self.tiers)
        lay.addWidget(tier_card)
        self.status = QLabel("")
        self.status.setObjectName("controllerStatus")
        self.status.setWordWrap(True)
        lay.addWidget(self.status)
        self.mock_banner = QLabel("")
        self.mock_banner.setObjectName("mockBanner")
        lay.addWidget(self.mock_banner)
        self.caps = make_table(["Capability", "Supported by this connector"], "capTable")
        self.caps.setMaximumHeight(170)
        lay.addWidget(self.caps)
        row = QHBoxLayout()
        self.test_btn, self.sync_btn = QPushButton("Test connection"), QPushButton("Sync client list now")
        self.test_btn.setObjectName("testConn")
        self.sync_btn.setObjectName("syncNow")
        row.addWidget(self.test_btn)
        row.addWidget(self.sync_btn)
        lay.addLayout(row)
        lay.addWidget(QLabel("Take action on a device from its Device details > Network actions tab (confirmation required). "
                             "Audit trail of every action:"))
        self.history = make_table(["Requested (UTC)", "Device", "Action", "By", "Status", "Controller", "Details"],
                                  "auditTable")
        lay.addWidget(self.history, 1)
        self.msg = QLabel("")
        lay.addWidget(self.msg)
        self.test_btn.clicked.connect(self.test)
        self.sync_btn.clicked.connect(self.sync)
        self.picker = QComboBox()
        self.picker.hide()
        self.refresh()

    def test(self) -> None:
        run_in_background(self.p.controller.test, lambda r, e: self.refresh())

    def sync(self) -> None:
        run_in_background(self.p.controller.sync, lambda r, e: (self.msg.setText(
            f"Sync failed: {e}" if e else f"Synced {r} clients from the controller."), self.refresh()))

    def refresh(self) -> None:
        s = self.p.controller.status()
        reach = "not tested" if s.reachable is None else ("reachable" if s.reachable else "UNREACHABLE")
        self.status.setText(f"Connector: {s.name}   |   {reach}   |   {s.message}"
                            + (f"   |   last error: {s.last_error}" if s.last_error else ""))
        self.mock_banner.setText("MOCK CONNECTOR: simulated for testing. It controls nothing real." if s.is_mock else "")
        fill_table(self.caps, [[c.value, "Supported" if c in s.capabilities else "Not supported / unavailable"]
                               for c in Capability])
        self.test_btn.setEnabled(s.configured)
        self.sync_btn.setEnabled(s.configured and Capability.CLIENT_INVENTORY in s.capabilities)
        hist = self.p.actions.history()
        fill_table(self.history, [[a["requested_at"][:19], a["device"] or "-", a["action"], a["requested_by"],
                                   a["status"], a["controller_id"] or "manual", a["details"] or ""] for a in hist])
