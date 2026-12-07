"""Settings: every Settings field, validated; backup and staged restore (SRS FR-100..104)."""

from __future__ import annotations

from dataclasses import fields, replace
from pathlib import Path
from typing import Any

from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDoubleSpinBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from ..core import paths
from ..core.config import CONNECTORS, LOG_LEVELS, Settings
from ..core.exceptions import ConfigError, WifiDefenderError
from ..core.pipeline import MonitoringPipeline
from ..storage.backup import backup_database, stage_restore
from .theme import make_page_header
from .widgets import UiHooks

LABELS = {
    "bpf_filter": "Capture filter (BPF, optional)", "gateway_ip": "Gateway IP (empty = auto-detect)",
    "trusted_ips": "Trusted IPs, exempt from DoS rules (comma separated)", "trusted_macs": "Trusted MACs (comma separated)",
    "alert_cooldown_s": "Alert cooldown (s)", "dos_pps_threshold": "DoS: packets/s threshold",
    "dos_syn_threshold": "DoS: SYN/s threshold", "dos_icmp_threshold": "DoS: ICMP/s threshold",
    "dns_response_threshold": "DNS: responses/s threshold", "dns_conflict_window_s": "DNS: conflict window (s)",
    "arp_max_ips_per_mac": "ARP: max IPs per MAC", "anomaly_enabled": "Anomaly scoring enabled",
    "anomaly_margin": "Anomaly margin (higher = fewer alerts)", "baseline_seconds": "Baseline target (s)",
    "local_networks": "Local networks (CIDR, comma separated; empty = /24 of adapter)",
    "active_scan_enabled": "Allow active ARP scan (own network only)", "connector": "Router connector",
    "controller_poll_s": "Controller poll interval (s)", "oui_file": "Vendor (OUI) list file (optional, IEEE oui.csv)",
    "store_dns_names": "Keep queried DNS names in alerts (privacy)", "tray_notifications": "Pop-up notifications",
    "notify_min_severity": "Minimum severity for pop-ups", "retention_events_days": "Keep resolved events (days)",
    "retention_activity_days": "Keep activity data (days)", "retention_observations_days": "Keep observation history (days)",
    "operator_name": "Your name for the audit trail", "log_level": "Log level"}
SKIP = {"iface", "first_run_done", "unknown_device_policy"}
CHOICES = {"connector": list(CONNECTORS), "log_level": list(LOG_LEVELS),
           "notify_min_severity": ["INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"]}


class SettingsPage(QWidget):
    def __init__(self, p: MonitoringPipeline) -> None:
        super().__init__()
        self.p = p
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(10)
        outer.addWidget(make_page_header("Settings", "Detection thresholds, network scope, ML sensitivity, and database backups"))
        body, self.form = QWidget(), QFormLayout()
        body.setLayout(self.form)
        self.widgets: dict[str, QWidget] = {}
        for f in fields(Settings):
            if f.name in SKIP:
                continue
            w = self._make(f.name, getattr(Settings(), f.name))
            w.setObjectName("set_" + f.name)
            self.widgets[f.name] = w
            self.form.addRow(LABELS.get(f.name, f.name), w)
        self.form.addRow("Unknown-device policy", QLabel("alert only (automatic blocking is not available)"))
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(body)
        outer.addWidget(scroll, 1)
        self.msg = QLabel("")
        self.msg.setObjectName("settingsMsg")
        self.msg.setWordWrap(True)
        outer.addWidget(self.msg)
        row = QHBoxLayout()
        self.b_save, self.b_defaults, self.b_backup, self.b_restore = (QPushButton("Save"), QPushButton("Restore defaults"),
                                                                       QPushButton("Back up database..."),
                                                                       QPushButton("Restore from backup..."))
        self.b_save.setObjectName("settingsSave")
        for b in (self.b_save, self.b_defaults, self.b_backup, self.b_restore):
            row.addWidget(b)
        outer.addLayout(row)
        self.b_save.clicked.connect(self.save)
        self.b_defaults.clicked.connect(self.restore_defaults)
        self.b_backup.clicked.connect(lambda: self._pick(True))
        self.b_restore.clicked.connect(lambda: self._pick(False))
        self.load(p.settings)

    def _make(self, name: str, default: Any) -> QWidget:
        if name in CHOICES:
            w = QComboBox()
            w.addItems(CHOICES[name])
            return w
        if isinstance(default, bool):
            return QCheckBox()
        if isinstance(default, int):
            s = QSpinBox()
            s.setRange(0, 10_000_000)
            return s
        if isinstance(default, float):
            d = QDoubleSpinBox()
            d.setRange(0.0, 100000.0)
            d.setDecimals(2)
            d.setSingleStep(0.05)
            return d
        return QLineEdit()

    def load(self, s: Settings) -> None:
        for name, w in self.widgets.items():
            v = getattr(s, name)
            if isinstance(w, QComboBox):
                w.setCurrentText(str(v))
            elif isinstance(w, QCheckBox):
                w.setChecked(bool(v))
            elif isinstance(w, (QSpinBox, QDoubleSpinBox)):
                w.setValue(v)
            else:
                w.setText(", ".join(v) if isinstance(v, list) else str(v))

    def collect(self) -> Settings:
        vals: dict[str, Any] = {}
        for name, w in self.widgets.items():
            if isinstance(w, QComboBox):
                vals[name] = w.currentText()
            elif isinstance(w, QCheckBox):
                vals[name] = w.isChecked()
            elif isinstance(w, (QSpinBox, QDoubleSpinBox)):
                vals[name] = w.value()
            elif isinstance(getattr(Settings(), name), list):
                vals[name] = [x.strip() for x in w.text().split(",") if x.strip()]
            else:
                vals[name] = w.text().strip()
        return replace(self.p.settings, **vals)

    def save(self) -> bool:
        s = self.collect()
        problems = s.problems()
        if problems:
            self.msg.setText("NOT saved - please fix:\n- " + "\n- ".join(problems))
            return False
        try:
            self.p.apply_settings(s)
        except ConfigError as exc:
            self.msg.setText(f"NOT saved: {exc}")
            return False
        self.msg.setText("Settings saved and applied.")
        return True

    def restore_defaults(self) -> None:
        keep = {k: getattr(self.p.settings, k) for k in ("operator_name", "first_run_done")}
        self.load(replace(Settings(), **keep))
        self.msg.setText("Defaults loaded into the form. Press Save to apply them.")

    def _pick(self, backup: bool) -> None:
        if backup:
            path, _ = QFileDialog.getSaveFileName(self, "Back up database", "wifi_defender_backup.db")
            if path:
                self.backup_to(Path(path))
        else:
            path, _ = QFileDialog.getOpenFileName(self, "Choose backup", "", "Database (*.db)")
            if path:
                self.restore_from(Path(path))

    def backup_to(self, path: Path) -> bool:
        try:
            backup_database(self.p.db, path)
        except WifiDefenderError as exc:
            self.msg.setText(f"Backup failed: {exc}")
            return False
        self.msg.setText(f"Backup written and verified: {path}")
        return True

    def restore_from(self, path: Path) -> bool:
        if not UiHooks.confirm(self, "Restore backup", "The backup replaces the current database the next time Wi-Fi "
                                                       "Defender starts (the current one is kept as a safety copy). Continue?"):
            return False
        try:
            stage_restore(path, paths.app_data_dir())
        except WifiDefenderError as exc:
            self.msg.setText(f"Cannot restore: {exc}")
            return False
        self.msg.setText("Backup verified and staged. RESTART Wi-Fi Defender to apply it.")
        return True
