"""Small reusable Qt helpers: tables, dialogs, charts. Status is always TEXT, never colour alone."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from PyQt6.QtCore import QObject, QPointF, Qt, pyqtSignal
from PyQt6.QtGui import QColor, QLinearGradient, QPainter, QPainterPath, QPen, QPolygonF
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QHeaderView,
    QInputDialog,
    QMessageBox,
    QTableWidget,
    QTableWidgetItem,
    QWidget,
)

ROLE_ID = Qt.ItemDataRole.UserRole


def make_table(headers: list[str], name: str = "") -> QTableWidget:
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    t.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    t.verticalHeader().setVisible(False)
    t.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
    t.horizontalHeader().setStretchLastSection(True)
    t.setAlternatingRowColors(True)
    if name:
        t.setObjectName(name)
    return t


def fill_table(t: QTableWidget, rows: list[list[Any]], ids: list[str] | None = None) -> None:
    sel = selected_id(t)
    t.setUpdatesEnabled(False)
    t.setRowCount(len(rows))
    for r, row in enumerate(rows):
        for c, v in enumerate(row):
            item = QTableWidgetItem("" if v is None else str(v))
            if c == 0 and ids is not None:
                item.setData(ROLE_ID, ids[r])
            t.setItem(r, c, item)
    if sel and ids and sel in ids:
        t.selectRow(ids.index(sel))
    t.setUpdatesEnabled(True)


def selected_id(t: QTableWidget) -> str | None:
    rows = t.selectionModel().selectedRows() if t.selectionModel() else []
    if not rows:
        return None
    item = t.item(rows[0].row(), 0)
    v = item.data(ROLE_ID) if item else None
    return str(v) if v else None


def confirm(parent: QWidget | None, title: str, text: str) -> bool:
    box = QMessageBox(parent)
    box.setWindowTitle(title)
    box.setText(text)
    box.setIcon(QMessageBox.Icon.Warning)
    box.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel)
    box.setDefaultButton(QMessageBox.StandardButton.Cancel)
    return box.exec() == QMessageBox.StandardButton.Yes


def info(parent: QWidget | None, title: str, text: str) -> None:
    QMessageBox.information(parent, title, text)


def warn(parent: QWidget | None, title: str, text: str) -> None:
    QMessageBox.warning(parent, title, text)


def ask_text(parent: QWidget | None, title: str, label: str, default: str = "") -> str | None:
    text, ok = QInputDialog.getText(parent, title, label, text=default)
    return text if ok else None


class UiHooks:
    """Indirection so tests can answer dialogs without a human."""

    confirm: Callable[..., bool] = staticmethod(confirm)
    ask_text: Callable[..., str | None] = staticmethod(ask_text)
    info: Callable[..., None] = staticmethod(info)
    warn: Callable[..., None] = staticmethod(warn)


class EventBridge(QObject):
    """Carries alert notifications from worker threads to the GUI thread."""

    event = pyqtSignal(dict, str)


class LineChart(QWidget):
    """Minimal line chart. Axis labels are drawn as text; colour is never the only cue."""

    def __init__(self, title: str = "", unit: str = "") -> None:
        super().__init__()
        self.title, self.unit = title, unit
        self.series: dict[str, list[float]] = {}
        self.setMinimumHeight(140)

    def set_series(self, series: dict[str, list[float]]) -> None:
        self.series = series
        self.update()

    def paintEvent(self, _e: Any) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h, pad_l, pad_t, pad_r, pad_b = self.width(), self.height(), 42, 28, 12, 12
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#0f172a"))
        p.drawRoundedRect(0, 0, w, h, 8, 8)
        p.setPen(QPen(QColor("#1e293b"), 1))
        p.drawRoundedRect(0, 0, w - 1, h - 1, 8, 8)

        p.setPen(QPen(QColor("#e2e8f0"), 1))
        p.drawText(12, 19, f"{self.title}" + (f" ({self.unit})" if self.unit else ""))
        allv = [v for s in self.series.values() for v in s]
        top = max(allv) if allv else 0
        gw, gh = max(1, w - pad_l - pad_r), max(1, h - pad_t - pad_b)

        # Subtle horizontal gridlines
        grid_pen = QPen(QColor("#1e293b"), 1, Qt.PenStyle.DashLine)
        label_pen = QPen(QColor("#64748b"), 1)
        for frac in (0.0, 0.5, 1.0):
            yy = int(pad_t + (1.0 - frac) * gh)
            p.setPen(grid_pen)
            p.drawLine(pad_l, yy, w - pad_r, yy)
            p.setPen(label_pen)
            p.drawText(6, yy + 4, f"{top * frac:g}")

        colors = [QColor("#38bdf8"), QColor("#f43f5e"), QColor("#22c55e"), QColor("#a855f7")]
        for i, (name, vals) in enumerate(self.series.items()):
            col = colors[i % len(colors)]
            if len(vals) >= 2 and top > 0:
                pts = [QPointF(pad_l + k * gw / (len(vals) - 1), pad_t + gh - (v / top) * gh)
                       for k, v in enumerate(vals)]
                if i == 0:
                    fill_path = QPainterPath()
                    fill_path.moveTo(pts[0].x(), pad_t + gh)
                    for pt in pts:
                        fill_path.lineTo(pt)
                    fill_path.lineTo(pts[-1].x(), pad_t + gh)
                    fill_path.closeSubpath()
                    grad = QLinearGradient(0, pad_t, 0, pad_t + gh)
                    grad.setColorAt(0.0, QColor(56, 189, 248, 70))
                    grad.setColorAt(1.0, QColor(56, 189, 248, 5))
                    p.fillPath(fill_path, grad)
                pen = QPen(col, 2)
                pen.setStyle(Qt.PenStyle.SolidLine if i % 2 == 0 else Qt.PenStyle.DashLine)
                p.setPen(pen)
                p.drawPolyline(QPolygonF(pts))
            p.setPen(QPen(col, 2))
            p.drawText(max(pad_l, w - 125), 18 + 14 * i, f"{'─' if i % 2 == 0 else '┈'} {name}")
        p.end()


class ShareBars(QWidget):
    """Horizontal bars with the value written as text (protocol distribution)."""

    def __init__(self) -> None:
        super().__init__()
        self.values: dict[str, float] = {}
        self.setMinimumHeight(115)

    def set_values(self, values: dict[str, float]) -> None:
        self.values = values
        self.update()

    def paintEvent(self, _e: Any) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        total = sum(self.values.values()) or 1
        colors = [QColor("#38bdf8"), QColor("#22c55e"), QColor("#f59e0b"), QColor("#a855f7"), QColor("#ec4899")]
        y = 6
        bar_w = max(40, self.width() - 170)
        for idx, (name, v) in enumerate(self.values.items()):
            frac = v / total
            p.setPen(QColor("#cbd5e1"))
            p.drawText(6, y + 12, f"{name:<5} {frac:6.1%} ({v:g})")
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor("#1e293b"))
            p.drawRoundedRect(156, y + 2, bar_w, 12, 4, 4)
            fill_w = int(bar_w * frac)
            if fill_w > 0:
                p.setBrush(colors[idx % len(colors)])
                p.drawRoundedRect(156, y + 2, max(4, fill_w), 12, 4, 4)
            y += 21
        p.end()
