"""History and reports: search, CSV export, HTML report (SRS FR-074/077/103)."""

from __future__ import annotations

import time
from pathlib import Path

from PyQt6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from ..core.pipeline import MonitoringPipeline
from ..reporting.csv_export import export_actions, export_devices, export_events
from ..reporting.incident_report import build_report_html
from .alerts_page import CATEGORIES, HEADERS, SEVERITIES, event_rows
from .theme import make_page_header
from .widgets import UiHooks, fill_table, make_table


class HistoryPage(QWidget):
    def __init__(self, p: MonitoringPipeline) -> None:
        super().__init__()
        self.p = p
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(10)
        lay.addWidget(make_page_header("History and reports", "Search historical events and export CSV or HTML incident reports"))
        row = QHBoxLayout()
        self.hours = QSpinBox()
        self.hours.setRange(0, 24 * 3650)
        self.hours.setSpecialValueText("All time")
        self.hours.setSuffix(" h back")
        self.sev, self.cat, self.status = QComboBox(), QComboBox(), QComboBox()
        self.sev.addItems(["All severities", *SEVERITIES])
        self.cat.addItems(["All categories", *CATEGORIES])
        self.status.addItems(["All statuses", "NEW", "ACKNOWLEDGED", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"])
        self.method = QComboBox()
        self.method.addItems(["All methods", "RULE", "ML", "SYSTEM"])
        self.text = QLineEdit()
        self.text.setPlaceholderText("Search text")
        self.search_btn = QPushButton("Search")
        self.search_btn.setObjectName("searchBtn")
        for w in (self.hours, self.sev, self.cat, self.status, self.method, self.text, self.search_btn):
            row.addWidget(w)
        lay.addLayout(row)
        self.table = make_table(HEADERS, "historyTable")
        lay.addWidget(self.table, 1)
        ex = QHBoxLayout()
        self.msg = QLabel("")
        self.msg.setObjectName("exportMsg")
        self.msg.setWordWrap(True)
        for label, fn in (("Export events (CSV)", lambda: self._pick("events.csv", self.export_events_to)),
                          ("Export devices (CSV)", lambda: self._pick("devices.csv", self.export_devices_to)),
                          ("Export actions audit (CSV)", lambda: self._pick("actions.csv", self.export_actions_to)),
                          ("Create report (HTML)", lambda: self._pick("report.html", self.export_report_to))):
            b = QPushButton(label)
            b.clicked.connect(fn)
            ex.addWidget(b)
        lay.addLayout(ex)
        lay.addWidget(self.msg)
        self.search_btn.clicked.connect(self.refresh)
        self.refresh()

    def filters(self) -> dict:
        h = self.hours.value()
        return {"since": time.time() - h * 3600 if h else None,
                "severities": [self.sev.currentText()] if self.sev.currentIndex() else None,
                "categories": [self.cat.currentText()] if self.cat.currentIndex() else None,
                "statuses": [self.status.currentText()] if self.status.currentIndex() else None,
                "method": self.method.currentText() if self.method.currentIndex() else None,
                "text": self.text.text() or None, "limit": 5000}

    def filters_text(self) -> str:
        f = {k: v for k, v in self.filters().items() if v not in (None, [], "") and k not in ("since", "limit")}
        return ", ".join(f"{k}={v}" for k, v in f.items()) or "none"

    def refresh(self) -> None:
        rows, ids = event_rows(self.p.alerts.search(**self.filters()))
        fill_table(self.table, rows, ids)

    def _pick(self, default: str, fn) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Save as", default)
        if path:
            fn(Path(path))

    def export_events_to(self, path: Path) -> int:
        n = export_events(self.p.alerts.search(**self.filters()), path)
        self.msg.setText(f"Exported {n} events to {path}")
        return n

    def export_devices_to(self, path: Path) -> int:
        n = export_devices(self.p.inventory.list_devices(), path)
        self.msg.setText(f"Exported {n} devices to {path}")
        return n

    def export_actions_to(self, path: Path) -> int:
        n = export_actions(self.p.db, path)
        self.msg.setText(f"Exported {n} audit records to {path}")
        return n

    def export_report_to(self, path: Path) -> int:
        events = self.p.alerts.search(**self.filters())
        h = self.hours.value()
        html = build_report_html(self.p.alerts, events, "Wi-Fi Defender incident report",
                                 f"last {h} hours" if h else "all recorded time", self.filters_text())
        path.write_text(html, encoding="utf-8")
        self.msg.setText(f"Report with {len(events)} events written to {path}")
        return len(events)


__all__ = ["HistoryPage", "UiHooks"]
