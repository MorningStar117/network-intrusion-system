"""Modern dark-slate theme and reusable layout helpers for Wi-Fi Defender."""

from __future__ import annotations

from PyQt6.QtWidgets import QFrame, QLabel, QPushButton, QVBoxLayout, QWidget

APP_STYLESHEET = """
QMainWindow, QDialog {
    background-color: #0b1120;
    color: #e2e8f0;
    font-family: "Segoe UI", "Inter", system-ui, sans-serif;
    font-size: 13px;
}

QWidget {
    color: #e2e8f0;
    background-color: transparent;
}

/* Sidebar */
QFrame#sidebar {
    background-color: #0f172a;
    border-right: 1px solid #1e293b;
}

QLabel#brandTitle {
    color: #f8fafc;
    font-size: 17px;
    font-weight: 700;
    padding: 4px 0 0 0;
}

QLabel#brandSubtitle {
    color: #38bdf8;
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.5px;
}

QListWidget#navigation {
    background-color: transparent;
    border: none;
    outline: none;
    padding: 6px 8px;
}

QListWidget#navigation::item {
    color: #94a3b8;
    padding: 10px 12px;
    margin: 2px 0;
    border-radius: 8px;
    font-weight: 500;
}

QListWidget#navigation::item:hover {
    background-color: #1e293b;
    color: #f1f5f9;
}

QListWidget#navigation::item:selected {
    background-color: #0c4a6e;
    color: #f8fafc;
    border-left: 3px solid #38bdf8;
    font-weight: 600;
}

/* Cards and panels */
QFrame#card, QFrame#kpiCard {
    background-color: #111827;
    border: 1px solid #1f2937;
    border-radius: 10px;
}

QFrame#kpiCard {
    background-color: #131c2e;
    border: 1px solid #1e293b;
}

QLabel#cardTitle {
    color: #94a3b8;
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.6px;
}

QLabel#pageTitle {
    color: #f8fafc;
    font-size: 20px;
    font-weight: 700;
}

QLabel#pageSubtitle {
    color: #94a3b8;
    font-size: 12px;
}

QLabel#demoBanner, QLabel#mockBanner {
    background-color: #451a03;
    border: 1px solid #b45309;
    color: #fde68a;
    border-radius: 8px;
    padding: 8px 12px;
    font-weight: 600;
}

QLabel#demoBanner:empty, QLabel#mockBanner:empty,
QLabel#reviewBanner:empty, QLabel#errorLabel:empty {
    padding: 0px;
    border: none;
    background-color: transparent;
    max-height: 0px;
}

QLabel#reviewBanner, QLabel#errorLabel {
    background-color: #450a0a;
    border: 1px solid #b91c1c;
    color: #fecaca;
    border-radius: 8px;
    padding: 8px 12px;
    font-weight: 600;
}

QLabel#visibilityNotice {
    color: #64748b;
    font-size: 11px;
    padding: 6px 10px;
    background-color: #0f172a;
    border: 1px solid #1e293b;
    border-radius: 6px;
}

/* Buttons */
QPushButton {
    background-color: #1e293b;
    color: #e2e8f0;
    border: 1px solid #334155;
    border-radius: 6px;
    padding: 7px 14px;
    font-weight: 600;
}

QPushButton:hover {
    background-color: #334155;
    border-color: #475569;
}

QPushButton:pressed {
    background-color: #0f172a;
}

QPushButton:disabled {
    background-color: #0f172a;
    color: #475569;
    border-color: #1e293b;
}

QPushButton[variant="primary"] {
    background-color: #0284c7;
    color: #ffffff;
    border-color: #0369a1;
}

QPushButton[variant="primary"]:hover {
    background-color: #0ea5e9;
}

QPushButton[variant="success"] {
    background-color: #15803d;
    color: #ffffff;
    border-color: #166534;
}

QPushButton[variant="success"]:hover {
    background-color: #16a34a;
}

QPushButton[variant="danger"] {
    background-color: #b91c1c;
    color: #ffffff;
    border-color: #991b1b;
}

QPushButton[variant="danger"]:hover {
    background-color: #dc2626;
}

/* Inputs */
QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox, QPlainTextEdit, QTextEdit {
    background-color: #0f172a;
    color: #f1f5f9;
    border: 1px solid #334155;
    border-radius: 6px;
    padding: 6px 9px;
    selection-background-color: #0284c7;
}

QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QDoubleSpinBox:focus, QPlainTextEdit:focus, QTextEdit:focus {
    border-color: #38bdf8;
}

QComboBox::drop-down {
    border: none;
    width: 24px;
}

QComboBox QAbstractItemView {
    background-color: #0f172a;
    color: #f1f5f9;
    border: 1px solid #334155;
    selection-background-color: #0284c7;
}

/* Tables */
QTableWidget {
    background-color: #0f172a;
    alternate-background-color: #131c2e;
    color: #e2e8f0;
    gridline-color: #1e293b;
    border: 1px solid #1e293b;
    border-radius: 8px;
    selection-background-color: #0c4a6e;
    selection-color: #f8fafc;
}

QTableWidget::item {
    padding: 5px 8px;
}

QHeaderView::section {
    background-color: #1e293b;
    color: #cbd5e1;
    padding: 7px 8px;
    border: none;
    border-right: 1px solid #334155;
    border-bottom: 1px solid #334155;
    font-weight: 600;
    font-size: 12px;
}

/* Tabs */
QTabWidget::pane {
    border: 1px solid #1e293b;
    border-radius: 8px;
    background-color: #111827;
    padding: 6px;
}

QTabBar::tab {
    background-color: #0f172a;
    color: #94a3b8;
    border: 1px solid #1e293b;
    border-bottom: none;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
    padding: 7px 14px;
    margin-right: 4px;
    font-weight: 600;
}

QTabBar::tab:selected {
    background-color: #111827;
    color: #38bdf8;
    border-color: #334155;
}

/* ProgressBar */
QProgressBar {
    background-color: #0f172a;
    border: 1px solid #334155;
    border-radius: 6px;
    text-align: center;
    color: #f8fafc;
    font-weight: 600;
    min-height: 20px;
}

QProgressBar::chunk {
    background-color: #0284c7;
    border-radius: 5px;
}

/* ScrollArea & ScrollBars */
QScrollArea {
    border: none;
    background-color: transparent;
}

QScrollBar:vertical {
    background: #0f172a;
    width: 10px;
    border-radius: 5px;
}

QScrollBar::handle:vertical {
    background: #334155;
    border-radius: 5px;
    min-height: 24px;
}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}

/* StatusBar */
QStatusBar {
    background-color: #0f172a;
    color: #94a3b8;
    border-top: 1px solid #1e293b;
    padding: 3px 8px;
}
"""


def make_card(title: str | None = None, object_name: str = "card") -> tuple[QFrame, QVBoxLayout]:
    """Create a styled dark card frame with an optional uppercase section title."""
    frame = QFrame()
    frame.setObjectName(object_name)
    lay = QVBoxLayout(frame)
    lay.setContentsMargins(14, 12, 14, 12)
    lay.setSpacing(6)
    if title:
        lbl = QLabel(title)
        lbl.setObjectName("cardTitle")
        lay.addWidget(lbl)
    return frame, lay


def make_page_header(title: str, subtitle: str = "") -> QWidget:
    """Create a consistent page header with title and optional muted subtitle."""
    box = QWidget()
    lay = QVBoxLayout(box)
    lay.setContentsMargins(0, 0, 0, 4)
    lay.setSpacing(2)
    t = QLabel(title)
    t.setObjectName("pageTitle")
    lay.addWidget(t)
    if subtitle:
        s = QLabel(subtitle)
        s.setObjectName("pageSubtitle")
        s.setWordWrap(True)
        lay.addWidget(s)
    return box


def style_button(btn: QPushButton, variant: str) -> QPushButton:
    """Apply a semantic button variant ('primary', 'success', 'danger')."""
    btn.setProperty("variant", variant)
    return btn
