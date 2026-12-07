"""Alerts / incidents (SRS 4.7)."""

from __future__ import annotations

import json

from PyQt6.QtWidgets import QComboBox, QHBoxLayout, QLineEdit, QPushButton, QTextEdit, QVBoxLayout, QWidget

from ..alerts.alert_service import STATUSES
from ..core.pipeline import MonitoringPipeline
from .devices_page import operator
from .theme import make_page_header
from .widgets import UiHooks, fill_table, make_table, selected_id

SEVERITIES = ["INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
CATEGORIES = ["ARP", "DNS", "DOS", "NEW_DEVICE", "ANOMALY", "SYSTEM"]


def event_rows(events: list[dict]) -> tuple[list[list[str]], list[str]]:
    rows = [[e["first_seen"][:19] + "Z", e["severity"], e["category"], e["rule_id"], e["detection_method"],
             e.get("device_name") or "-", e["status"], str(e["occurrences"]), e["description"][:150]] for e in events]
    return rows, [e["event_id"] for e in events]


HEADERS = ["First seen (UTC)", "Severity", "Category", "Rule", "Method", "Device", "Status", "Count", "Summary"]


def render_detail(e: dict) -> str:
    kind = {"ML": "machine-learning anomaly", "RULE": "rule-based", "SYSTEM": "system"}[e["detection_method"]]
    out = [f"[{e['severity']}] {e['category']} / {e['rule_id']}   ({kind})",
           f"Status: {e['status']}   First: {e['first_seen']}   Last: {e['last_seen']}   Count: {e['occurrences']}",
           f"Device: {e.get('device_name') or 'not linked'}   Source: {e.get('source') or '-'}   Target: {e.get('target') or '-'}",
           "", "WHAT HAPPENED", e["description"], "", "SUGGESTED NEXT STEP", e.get("recommended_step") or "-", "",
           "LIMITATIONS", e.get("limitations") or "-", "", "EVIDENCE"]
    for ev in e.get("evidence", []):
        try:
            out.append(json.dumps(json.loads(ev["evidence_json"]), indent=2))
        except ValueError:
            out.append(ev["evidence_json"])
    if e.get("admin_notes"):
        out += ["", "NOTES / AUDIT", e["admin_notes"]]
    return "\n".join(out)


class AlertsPage(QWidget):
    def __init__(self, p: MonitoringPipeline) -> None:
        super().__init__()
        self.p = p
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(10)
        lay.addWidget(make_page_header("Alerts / incidents", "Security events from rule-based detectors and anomaly scoring"))
        row = QHBoxLayout()
        self.sev, self.cat, self.status = QComboBox(), QComboBox(), QComboBox()
        self.sev.addItems(["All severities", *SEVERITIES])
        self.cat.addItems(["All categories", *CATEGORIES])
        self.status.addItems(["Open (New/Ack/Investigating)", "All statuses", *STATUSES])
        self.text = QLineEdit()
        self.text.setPlaceholderText("Search text")
        for w in (self.sev, self.cat, self.status, self.text):
            row.addWidget(w)
        lay.addLayout(row)
        self.table = make_table(HEADERS, "alertTable")
        lay.addWidget(self.table, 2)
        self.detail = QTextEdit()
        self.detail.setReadOnly(True)
        self.detail.setObjectName("alertDetail")
        lay.addWidget(self.detail, 2)
        btns = QHBoxLayout()
        self.buttons: dict[str, QPushButton] = {}
        for label, st in (("Acknowledge", "ACKNOWLEDGED"), ("Investigating", "INVESTIGATING"), ("Resolve", "RESOLVED"),
                          ("False positive", "FALSE_POSITIVE")):
            b = QPushButton(label)
            b.setObjectName("btn_" + st)
            b.clicked.connect(lambda _c=False, s=st: self.set_status(s))
            self.buttons[st] = b
            btns.addWidget(b)
        self.note_btn = QPushButton("Add note")
        self.note_btn.setObjectName("btn_note")
        self.note_btn.clicked.connect(self.add_note)
        btns.addWidget(self.note_btn)
        lay.addLayout(btns)
        for w in (self.sev, self.cat, self.status):
            w.currentIndexChanged.connect(self.refresh)
        self.text.textChanged.connect(self.refresh)
        self.table.itemSelectionChanged.connect(self.show_detail)
        self.refresh()

    def filters(self) -> dict:
        s = self.status.currentText()
        return {"severities": [self.sev.currentText()] if self.sev.currentIndex() else None,
                "categories": [self.cat.currentText()] if self.cat.currentIndex() else None,
                "statuses": (["NEW", "ACKNOWLEDGED", "INVESTIGATING"] if s.startswith("Open") else
                             None if s.startswith("All") else [s]), "text": self.text.text() or None}

    def refresh(self) -> None:
        ev = self.p.alerts.search(**self.filters())
        rows, ids = event_rows(ev)
        fill_table(self.table, rows, ids)
        self.show_detail()

    def show_detail(self) -> None:
        eid = selected_id(self.table)
        e = self.p.alerts.get(eid) if eid else None
        self.detail.setPlainText(render_detail(e) if e else "Select an alert to see why it was raised and the evidence.")
        for b in (*self.buttons.values(), self.note_btn):
            b.setEnabled(e is not None)

    def set_status(self, status: str) -> None:
        eid = selected_id(self.table)
        who = operator(self.p, self) if eid else None
        if eid and who:
            self.p.alerts.set_status(eid, status, who)
            self.refresh()

    def add_note(self) -> None:
        eid = selected_id(self.table)
        if not eid:
            return
        who = operator(self.p, self)
        note = UiHooks.ask_text(self, "Add note", "Investigation note:") if who else None
        if who and note:
            self.p.alerts.add_note(eid, who, note)
            self.show_detail()
