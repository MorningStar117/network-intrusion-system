"""Trust management: review queue with evidence (SRS 4.3, plan 8.1 #7)."""

from __future__ import annotations

from PyQt6.QtCore import pyqtSignal
from PyQt6.QtWidgets import QCheckBox, QHBoxLayout, QLabel, QPlainTextEdit, QPushButton, QVBoxLayout, QWidget

from ..core.pipeline import MonitoringPipeline
from .devices_page import dev_row, operator
from .theme import make_page_header
from .widgets import UiHooks, fill_table, make_table, selected_id


class TrustPage(QWidget):
    open_device = pyqtSignal(str)

    def __init__(self, p: MonitoringPipeline) -> None:
        super().__init__()
        self.p = p
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(10)
        lay.addWidget(make_page_header("Trust management", "Review unknown devices and approve trusted ones or mark untrusted"))
        lay.addWidget(QLabel("Unknown does NOT mean malicious: review each device, then approve it or mark it Untrusted. "
                             "Trust is a decision you make; it is separate from whether a device is blocked."))
        self.show_trusted = QCheckBox("Also show Trusted devices")
        lay.addWidget(self.show_trusted)
        self.table = make_table(["Name", "Trust", "Enforcement", "Presence", "IP", "MAC", "Vendor (estimate)", "First seen",
                                 "Last seen", "Source"], "trustTable")
        lay.addWidget(self.table, 2)
        self.evidence = QPlainTextEdit()
        self.evidence.setReadOnly(True)
        self.evidence.setObjectName("trustEvidence")
        lay.addWidget(self.evidence, 1)
        row = QHBoxLayout()
        self.b_approve, self.b_untrust, self.b_open = (QPushButton("Approve as Trusted"), QPushButton("Mark Untrusted"),
                                                       QPushButton("Open details"))
        self.b_approve.setObjectName("trustApprove")
        self.b_untrust.setObjectName("trustUntrust")
        for b in (self.b_approve, self.b_untrust, self.b_open):
            row.addWidget(b)
        lay.addLayout(row)
        self.show_trusted.toggled.connect(self.refresh)
        self.table.itemSelectionChanged.connect(self.show_evidence)
        self.b_approve.clicked.connect(lambda: self.decide(True))
        self.b_untrust.clicked.connect(lambda: self.decide(False))
        self.b_open.clicked.connect(lambda: selected_id(self.table) and self.open_device.emit(selected_id(self.table)))
        self.refresh()

    def refresh(self) -> None:
        devs = [d for d in self.p.inventory.list_devices()
                if self.show_trusted.isChecked() or d["trust_status"] != "TRUSTED" or d["needs_review"]]
        devs.sort(key=lambda d: (not d["needs_review"], d["trust_status"] != "UNKNOWN"))
        gw = self.p.gateway_ip()
        fill_table(self.table, [dev_row(d, gw) for d in devs], [d["device_id"] for d in devs])
        self.show_evidence()

    def show_evidence(self) -> None:
        did = selected_id(self.table)
        d = self.p.inventory.get_device(did) if did else None
        for b in (self.b_approve, self.b_untrust, self.b_open):
            b.setEnabled(d is not None)
        if not d:
            self.evidence.setPlainText("Select a device to see the identity evidence the decision will be based on.")
            return
        lines = [f"Identity confidence: {d['identity_confidence']}", f"Needs review: {'YES' if d['needs_review'] else 'no'}",
                 d.get("notes") or "", "", "Identifiers seen (with source):"]
        lines += [f"  {i['identifier_type']}: {i['identifier_value']}  [{i['source']}, {i['confidence']}]"
                  for i in self.p.inventory.identifiers(did)]
        lines += ["", "A MAC address, name or vendor is not proof of who owns a device; randomised MACs can change."]
        self.evidence.setPlainText("\n".join(lines))

    def decide(self, approve: bool) -> None:
        did = selected_id(self.table)
        who = operator(self.p, self) if did else None
        if not (did and who):
            return
        reason = UiHooks.ask_text(self, "Reason", "Reason / note (optional):")
        if reason is None:
            return
        (self.p.trust.approve if approve else self.p.trust.mark_untrusted)(did, who, reason)
        self.refresh()
