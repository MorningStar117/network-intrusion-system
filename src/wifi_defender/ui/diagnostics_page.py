"""Diagnostics page: setup checks with plain-language guidance (FR-002, FR-004)."""

from __future__ import annotations

from collections.abc import Callable

from PyQt6.QtCore import QTimer
from PyQt6.QtWidgets import (
    QFileDialog,
    QHeaderView,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ..app import AppContext
from ..capture.adapter_manager import AdapterInfo
from ..capture.npcap_check import NpcapStatus
from ..diagnostics.health_service import CheckResult, run_diagnostics
from ..diagnostics.support_bundle import create_support_bundle
from .background import run_in_background
from .theme import make_page_header, style_button


class DiagnosticsPage(QWidget):
    COLUMNS = ["Check", "Status", "Details", "What to do"]

    def __init__(self, ctx: AppContext,
                 adapters_provider: Callable[[], list[AdapterInfo]] | None = None,
                 npcap: NpcapStatus | None = None) -> None:
        super().__init__()
        self.ctx, self._provider, self._npcap = ctx, adapters_provider, npcap
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)
        layout.addWidget(make_page_header("Diagnostics", "Verify Npcap, adapters, database, and export a support bundle"))
        self.run_btn = style_button(QPushButton("Run checks"), "primary")
        self.run_btn.setObjectName("runChecks")
        self.bundle_btn = QPushButton("Create support bundle...")
        self.bundle_btn.setObjectName("bundleBtn")
        self.bundle_msg = QLabel("")
        self.bundle_msg.setWordWrap(True)
        layout.addWidget(self.run_btn)
        layout.addWidget(self.bundle_btn)
        layout.addWidget(self.bundle_msg)
        self.table = QTableWidget(0, len(self.COLUMNS))
        self.table.setObjectName("diagTable")
        self.table.setHorizontalHeaderLabels(self.COLUMNS)
        header = self.table.horizontalHeader()
        if header is not None:
            header.setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.table, 1)
        self.run_btn.clicked.connect(self.run)
        self.bundle_btn.clicked.connect(self._bundle)
        QTimer.singleShot(0, self.run)

    def _bundle(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Save support bundle", "wifi_defender_support.zip")
        if path:
            self.make_bundle(path)

    def make_bundle(self, path: str) -> None:
        from pathlib import Path
        out = create_support_bundle(self.ctx, Path(path))
        self.bundle_msg.setText(f"Support bundle written to {out} (no database, packets or credentials inside).")

    def run(self) -> None:
        self.run_btn.setEnabled(False)
        run_in_background(
            lambda: run_diagnostics(self.ctx, self._provider, self._npcap), self._show)

    def _show(self, results: list[CheckResult] | None, error: Exception | None) -> None:
        self.run_btn.setEnabled(True)
        if error is not None:
            results = [CheckResult("Diagnostics", "FAIL", f"Checks could not run: {error}")]
        self.table.setRowCount(0)
        for r in results or []:
            row = self.table.rowCount()
            self.table.insertRow(row)
            # status is always text, never colour alone (SRS 7.5)
            for col, text in enumerate([r.name, r.status, r.message, r.guidance]):
                self.table.setItem(row, col, QTableWidgetItem(text))
