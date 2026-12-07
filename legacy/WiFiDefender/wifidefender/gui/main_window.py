"""PyQt6 user interface: dashboard, log viewer and settings."""
import sys
import time
from collections import deque
from datetime import datetime

from PyQt6.QtCore import QObject, QPointF, QRectF, Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QBrush, QColor, QPainter, QPen, QPolygonF
from PyQt6.QtWidgets import (
    QAbstractItemView, QApplication, QCheckBox, QComboBox, QDoubleSpinBox, QFileDialog,
    QFormLayout, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMainWindow, QMessageBox,
    QPushButton, QSpinBox, QStyle, QSystemTrayIcon, QTableWidget, QTableWidgetItem,
    QTabWidget, QVBoxLayout, QWidget)

from ..config import Settings
from ..engine import DetectionEngine
from ..models import SEVERITIES
from ..storage import AlertStore

SEV_COLOURS = {"LOW": "#e8f0fe", "MEDIUM": "#fff4cc", "HIGH": "#ffd9b3", "CRITICAL": "#ffb3b3"}


class Bridge(QObject):
    """Carries engine callbacks (worker thread) to the GUI thread safely."""
    alert = pyqtSignal(object)
    stats = pyqtSignal(float, float)
    status = pyqtSignal(str)


class RateGraph(QWidget):
    def __init__(self):
        super().__init__()
        self.values = deque([0.0] * 120, maxlen=120)
        self.setMinimumHeight(140)

    def push(self, v):
        self.values.append(v)
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = QRectF(self.rect()).adjusted(34, 8, -8, -18)
        p.fillRect(self.rect(), QColor("#ffffff"))
        p.setPen(QPen(QColor("#cccccc")))
        p.drawRect(r)
        top = max(max(self.values), 10.0)
        p.setPen(QPen(QColor("#555555")))
        p.drawText(2, int(r.top()) + 10, f"{int(top)}")
        p.drawText(2, int(r.bottom()), "0")
        p.drawText(int(r.left()), int(self.rect().bottom()) - 3, "last 2 minutes - packets/second")
        n = len(self.values)
        pts = [QPointF(r.left() + r.width() * i / (n - 1), r.bottom() - r.height() * v / top)
               for i, v in enumerate(self.values)]
        p.setPen(QPen(QColor("#1a73e8"), 2))
        p.drawPolyline(QPolygonF(pts))


def make_table(headers):
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    t.horizontalHeader().setSectionResizeMode(len(headers) - 1, QHeaderView.ResizeMode.Stretch)
    t.verticalHeader().setVisible(False)
    return t


def add_row(table, cells, severity, at_top=True):
    row = 0 if at_top else table.rowCount()
    table.insertRow(row)
    for c, text in enumerate(cells):
        item = QTableWidgetItem(str(text))
        item.setBackground(QBrush(QColor(SEV_COLOURS.get(severity, "#ffffff"))))
        item.setForeground(QBrush(QColor("#000000")))
        table.setItem(row, c, item)


def fmt_ts(ts):
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


class MainWindow(QMainWindow):
    def __init__(self, demo=False):
        super().__init__()
        self.setWindowTitle("Wi-Fi Defender - Network Intrusion Detection")
        self.resize(980, 640)
        self.settings = Settings.load()
        self.store = AlertStore(self.settings.db_path)
        self.engine = DetectionEngine(self.settings, self.store)
        self.source = None
        self.last_tray = 0.0
        self.bridge = Bridge()
        self.engine.on_alert.append(self.bridge.alert.emit)
        self.engine.on_stats.append(lambda ts, pps, bps: self.bridge.stats.emit(pps, bps))
        self.engine.on_status.append(self.bridge.status.emit)
        self.bridge.alert.connect(self.on_alert)
        self.bridge.stats.connect(self.on_stats)
        self.bridge.status.connect(self.on_status)

        self.tray = QSystemTrayIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_ComputerIcon), self)
        self.tray.setToolTip("Wi-Fi Defender")
        self.tray.show()

        tabs = QTabWidget()
        tabs.addTab(self._dashboard(demo), "Dashboard")
        tabs.addTab(self._logs(), "Alert log")
        tabs.addTab(self._settings_tab(), "Settings")
        self.setCentralWidget(tabs)
        self.statusBar().showMessage("Ready. Choose an interface and press Start.")
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh_counters)
        self.timer.start(1000)
        self.load_interfaces()
        self.refresh_logs()

    # ---------------- dashboard ----------------
    def _dashboard(self, demo):
        w = QWidget()
        lay = QVBoxLayout(w)
        row = QHBoxLayout()
        self.iface = QComboBox()
        self.iface.setMinimumWidth(320)
        self.demo = QCheckBox("Demo mode (simulated traffic and attacks)")
        self.demo.setChecked(demo)
        self.btn = QPushButton("Start monitoring")
        self.btn.clicked.connect(self.toggle)
        row.addWidget(QLabel("Network adapter:"))
        row.addWidget(self.iface)
        row.addWidget(self.demo)
        row.addStretch()
        row.addWidget(self.btn)
        lay.addLayout(row)
        self.lbl = {k: QLabel("0") for k in ("Packets", "Rate (pkt/s)", "Alerts", "Dropped")}
        stats = QHBoxLayout()
        for k, v in self.lbl.items():
            box = QVBoxLayout()
            v.setStyleSheet("font-size: 20pt; font-weight: bold;")
            v.setAlignment(Qt.AlignmentFlag.AlignCenter)
            cap = QLabel(k)
            cap.setAlignment(Qt.AlignmentFlag.AlignCenter)
            box.addWidget(v)
            box.addWidget(cap)
            stats.addLayout(box)
        lay.addLayout(stats)
        self.graph = RateGraph()
        lay.addWidget(self.graph)
        lay.addWidget(QLabel("Live alerts (newest first)"))
        self.feed = make_table(["Time", "Severity", "Type", "Source", "Details"])
        lay.addWidget(self.feed, 1)
        return w

    def load_interfaces(self):
        self.iface.clear()
        try:
            from ..sniffer import list_interfaces
            for name, desc, ip in list_interfaces():
                self.iface.addItem(f"{desc}  {ip}".strip(), name)
        except Exception as exc:
            self.iface.addItem("(no adapters found - is Npcap installed?)", "")
            self.statusBar().showMessage(f"Could not list adapters: {exc}")
        i = self.iface.findData(self.settings.iface)
        if i >= 0:
            self.iface.setCurrentIndex(i)

    def toggle(self):
        if self.source is not None:
            self.stop()
            return
        if self.demo.isChecked():
            from ..simulator import GW_IP, ME_IP, TrafficSimulator
            self.settings.gateway_ip = self.settings.gateway_ip or GW_IP
            self.settings.ignore_sources = list(set(self.settings.ignore_sources + [ME_IP]))
            self.engine.apply_settings(self.settings)
            self.source = TrafficSimulator(self.engine.submit)
        else:
            name = self.iface.currentData()
            if not name:
                QMessageBox.warning(self, "No adapter", "Select a network adapter first "
                                    "(Npcap must be installed).")
                return
            from ..sniffer import Sniffer
            self.settings.iface = name
            self.settings.save()
            self.source = Sniffer(name, self.engine.submit, self.settings.bpf_filter)
        try:
            self.engine.start()
            self.source.start()
        except Exception as exc:
            self.source = None
            QMessageBox.critical(self, "Could not start capture",
                                 f"{exc}\n\nInstall Npcap (https://npcap.com) and, if needed, "
                                 "run Wi-Fi Defender as Administrator.")
            return
        self.btn.setText("Stop monitoring")
        self.statusBar().showMessage("Monitoring...")

    def stop(self):
        if self.source is not None:
            self.source.stop()
            self.source = None
        self.engine.stop()
        self.btn.setText("Start monitoring")
        self.statusBar().showMessage("Stopped.")

    # ---------------- engine events ----------------
    def on_alert(self, a):
        add_row(self.feed, [fmt_ts(a.ts), a.severity, a.type, a.source or a.target, a.message], a.severity)
        while self.feed.rowCount() > 200:
            self.feed.removeRow(self.feed.rowCount() - 1)
        if (self.settings.tray_notifications and a.severity in ("HIGH", "CRITICAL")
                and time.time() - self.last_tray > 5):
            self.last_tray = time.time()
            self.tray.showMessage(f"{a.severity}: {a.type}", a.message,
                                  QSystemTrayIcon.MessageIcon.Warning, 6000)

    def on_stats(self, pps, _bps):
        self.graph.push(pps)
        self.lbl["Rate (pkt/s)"].setText(str(int(pps)))

    def on_status(self, msg):
        self.statusBar().showMessage(msg)
        if hasattr(self, "train_lbl"):
            self.train_lbl.setText(msg)

    def refresh_counters(self):
        self.lbl["Packets"].setText(str(self.engine.packets))
        self.lbl["Alerts"].setText(str(self.engine.alerts))
        self.lbl["Dropped"].setText(str(self.engine.dropped))

    # ---------------- log viewer ----------------
    def _logs(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        row = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search type, address or message...")
        self.search.returnPressed.connect(self.refresh_logs)
        self.sev = QComboBox()
        self.sev.addItems(["All severities"] + list(SEVERITIES))
        row.addWidget(self.search, 1)
        row.addWidget(self.sev)
        for text, fn in (("Search", self.refresh_logs), ("Export CSV", self.export_csv),
                         ("Clear log", self.clear_logs)):
            b = QPushButton(text)
            b.clicked.connect(fn)
            row.addWidget(b)
        lay.addLayout(row)
        self.log_table = make_table(["Time", "Severity", "Type", "Source", "Target", "Message"])
        lay.addWidget(self.log_table, 1)
        return w

    def refresh_logs(self):
        sev = self.sev.currentText() if self.sev.currentIndex() > 0 else ""
        self.log_table.setRowCount(0)
        for ts, severity, typ, src, dst, msg in self.store.query(self.search.text().strip(), sev):
            add_row(self.log_table, [fmt_ts(ts), severity, typ, src, dst, msg], severity, at_top=False)

    def export_csv(self):
        path, _ = QFileDialog.getSaveFileName(self, "Export alert log", "wifi_defender_alerts.csv",
                                              "CSV files (*.csv)")
        if path:
            self.store.export_csv(path)
            self.statusBar().showMessage(f"Exported to {path}")

    def clear_logs(self):
        if QMessageBox.question(self, "Clear log", "Delete all stored alerts?") == \
                QMessageBox.StandardButton.Yes:
            self.store.clear()
            self.refresh_logs()

    # ---------------- settings ----------------
    def _settings_tab(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        form = QFormLayout()
        s = self.settings

        def spin(value, lo, hi):
            b = QSpinBox()
            b.setRange(lo, hi)
            b.setValue(int(value))
            return b

        self.f_gateway = QLineEdit(s.gateway_ip)
        self.f_gateway.setPlaceholderText("e.g. 192.168.1.1 (enables CRITICAL gateway alerts)")
        self.f_ignore = QLineEdit(", ".join(s.ignore_sources))
        self.f_ignore.setPlaceholderText("IPs exempt from DoS rules, comma separated (e.g. this PC)")
        self.f_pps = spin(s.dos_pps_threshold, 50, 1_000_000)
        self.f_syn = spin(s.dos_syn_threshold, 10, 100_000)
        self.f_icmp = spin(s.dos_icmp_threshold, 10, 100_000)
        self.f_dns = spin(s.dns_response_threshold, 5, 100_000)
        self.f_cool = QDoubleSpinBox()
        self.f_cool.setRange(1, 3600)
        self.f_cool.setValue(s.alert_cooldown)
        self.f_ml = QCheckBox("Enable machine-learning anomaly detection")
        self.f_ml.setChecked(s.anomaly_enabled)
        self.f_margin = QDoubleSpinBox()
        self.f_margin.setRange(0.0, 0.5)
        self.f_margin.setSingleStep(0.01)
        self.f_margin.setValue(s.anomaly_margin)
        self.f_base = spin(s.baseline_seconds, 60, 7200)
        self.f_tray = QCheckBox("Show pop-up notifications for HIGH / CRITICAL alerts")
        self.f_tray.setChecked(s.tray_notifications)
        for label, widget in (("Gateway IP", self.f_gateway), ("Trusted sources", self.f_ignore),
                              ("DoS: packets/s per source", self.f_pps),
                              ("DoS: SYN/s per source", self.f_syn),
                              ("DoS: ICMP/s per source", self.f_icmp),
                              ("DNS: responses/s per server", self.f_dns),
                              ("Repeat-alert cooldown (s)", self.f_cool), ("", self.f_ml),
                              ("ML sensitivity margin (higher = fewer alerts)", self.f_margin),
                              ("Baseline length (s)", self.f_base), ("", self.f_tray)):
            form.addRow(label, widget)
        lay.addLayout(form)
        row = QHBoxLayout()
        save = QPushButton("Save settings")
        save.clicked.connect(self.save_settings)
        train = QPushButton("Learn baseline now")
        train.setToolTip("Start monitoring first, then use the network normally while it learns.")
        train.clicked.connect(self.learn_baseline)
        reset = QPushButton("Reset ARP table")
        reset.clicked.connect(self.engine.reset_arp_table)
        for b in (save, train, reset):
            row.addWidget(b)
        row.addStretch()
        lay.addLayout(row)
        self.train_lbl = QLabel("No baseline model yet." if not self.engine.model.ready
                                else "Baseline model loaded.")
        lay.addWidget(self.train_lbl)
        lay.addStretch()
        return w

    def save_settings(self):
        s = self.settings
        s.gateway_ip = self.f_gateway.text().strip()
        s.ignore_sources = [x.strip() for x in self.f_ignore.text().split(",") if x.strip()]
        s.dos_pps_threshold, s.dos_syn_threshold = self.f_pps.value(), self.f_syn.value()
        s.dos_icmp_threshold, s.dns_response_threshold = self.f_icmp.value(), self.f_dns.value()
        s.alert_cooldown, s.anomaly_enabled = self.f_cool.value(), self.f_ml.isChecked()
        s.anomaly_margin, s.baseline_seconds = self.f_margin.value(), self.f_base.value()
        s.tray_notifications = self.f_tray.isChecked()
        s.save()
        self.engine.apply_settings(s)
        self.statusBar().showMessage("Settings saved.")

    def learn_baseline(self):
        if self.source is None:
            QMessageBox.information(self, "Start monitoring first",
                                    "Press 'Start monitoring', then click 'Learn baseline now'.")
            return
        self.save_settings()
        self.engine.start_baseline(self.settings.baseline_seconds)

    def closeEvent(self, event):
        self.stop()
        self.store.close()
        event.accept()


def run_gui(demo=False):
    app = QApplication(sys.argv)
    win = MainWindow(demo=demo)
    win.show()
    return app.exec()
