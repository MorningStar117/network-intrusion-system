"""Machine-learning management with baseline transparency & contamination warnings (SRS 4.6)."""

from __future__ import annotations

import json
from dataclasses import replace

from PyQt6.QtWidgets import (
    QCheckBox,
    QDoubleSpinBox,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from ..core.pipeline import MIN_BASELINE, MIN_DEVICE_SAMPLES, MonitoringPipeline
from .background import run_in_background
from .theme import make_card, make_page_header, style_button
from .widgets import fill_table, make_table


def _fmt_num(val: float | None, is_share: bool = False) -> str:
    if val is None:
        return "-"
    if is_share:
        return f"{val:.1%}"
    if val >= 100:
        return f"{val:,.0f}"
    return f"{val:.2f}"


class MlPage(QWidget):
    def __init__(self, p: MonitoringPipeline) -> None:
        super().__init__()
        self.p = p
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(10)
        lay.addWidget(make_page_header(
            "Machine learning (Isolation Forest)",
            "Secondary anomaly detector: learns what NORMAL traffic on your Wi-Fi looks like and flags unusual "
            "1-second windows. Rule-based detectors always keep working even if no model is active.",
        ))

        # Baseline collection & live contamination warnings card
        base_card, b_lay = make_card("BASELINE COLLECTION & LIVE HEALTH")
        top_row = QHBoxLayout()
        self.status = QLabel("")
        self.status.setObjectName("mlStatus")
        self.status.setWordWrap(True)
        self.health_badge = QLabel("HEALTH: CLEAN")
        self.health_badge.setObjectName("baselineHealth")
        top_row.addWidget(self.status, 1)
        top_row.addWidget(self.health_badge)
        b_lay.addLayout(top_row)

        self.progress = QProgressBar()
        self.progress.setObjectName("baselineProgress")
        self.progress.setRange(0, MIN_BASELINE)
        self.progress.setValue(0)
        self.progress.setFormat(f"%v / {MIN_BASELINE} active 1-second windows (%p%)")
        b_lay.addWidget(self.progress)

        self.warnings_box = QPlainTextEdit()
        self.warnings_box.setReadOnly(True)
        self.warnings_box.setObjectName("mlWarnings")
        self.warnings_box.setMaximumHeight(92)
        b_lay.addWidget(self.warnings_box)

        btn_row = QHBoxLayout()
        self.b_start = style_button(QPushButton("Start collecting baseline"), "primary")
        self.b_stop = QPushButton("Stop collecting")
        self.b_discard = style_button(QPushButton("Discard & restart"), "danger")
        self.b_train = style_button(QPushButton("Train model"), "success")
        self.b_start.setObjectName("mlStart")
        self.b_stop.setObjectName("mlStop")
        self.b_discard.setObjectName("mlDiscard")
        self.b_train.setObjectName("mlTrain")
        self.exclude_flagged = QCheckBox("Exclude flagged/alert windows when training")
        self.exclude_flagged.setObjectName("excludeFlagged")
        self.exclude_flagged.setChecked(True)
        for w in (self.b_start, self.b_stop, self.b_discard, self.b_train, self.exclude_flagged):
            btn_row.addWidget(w)
        btn_row.addStretch(1)
        b_lay.addLayout(btn_row)
        lay.addWidget(base_card)

        # Tabs: What it's learning / Per-device baselines / Models & sensitivity
        self.tabs = QTabWidget()
        lay.addWidget(self.tabs, 1)

        # Tab 1: 11 features live breakdown
        feat_tab = QWidget()
        ft_lay = QVBoxLayout(feat_tab)
        ft_lay.addWidget(QLabel(
            "These 11 measurements are recorded for every 1-second window with traffic. "
            "Training teaches the Isolation Forest what typical values look like on your network:"
        ))
        self.feature_table = make_table(
            ["Feature", "What it learns", "Latest", "Baseline avg", "Min – Max"],
            "featureTable",
        )
        ft_lay.addWidget(self.feature_table, 1)
        self.tabs.addTab(feat_tab, "What it's learning (11 features)")

        # Tab 2: Per-device baseline contributions
        dev_tab = QWidget()
        dt_lay = QVBoxLayout(dev_tab)
        dt_lay.addWidget(QLabel(
            f"Devices contributing traffic during baseline collection. A device needs at least {MIN_DEVICE_SAMPLES} "
            "windows to get its own per-device anomaly model:"
        ))
        self.dev_table = make_table(["Device", "MAC", "Windows collected", "Per-device model ready?"], "devBaselineTable")
        dt_lay.addWidget(self.dev_table, 1)
        self.tabs.addTab(dev_tab, "Per-device baselines")

        # Tab 3: Sensitivity & Trained Models
        mod_tab = QWidget()
        mt_lay = QVBoxLayout(mod_tab)
        sens_row = QHBoxLayout()
        self.margin = QDoubleSpinBox()
        self.margin.setRange(0.0, 0.5)
        self.margin.setSingleStep(0.01)
        self.margin.setDecimals(2)
        self.margin.setValue(p.settings.anomaly_margin)
        self.enabled = QCheckBox("Anomaly scoring enabled")
        self.enabled.setChecked(p.settings.anomaly_enabled)
        self.apply_btn = style_button(QPushButton("Apply sensitivity"), "primary")
        self.apply_btn.setObjectName("mlApply")
        sens_row.addWidget(QLabel("Decision margin (higher = fewer alerts):"))
        for w in (self.margin, self.enabled, self.apply_btn):
            sens_row.addWidget(w)
        sens_row.addStretch(1)
        mt_lay.addLayout(sens_row)

        self.result = QPlainTextEdit()
        self.result.setReadOnly(True)
        self.result.setObjectName("mlResult")
        self.result.setMaximumHeight(95)
        self.result.setPlaceholderText("Training results and validation false-positive rate will appear here.")
        mt_lay.addWidget(self.result)

        self.models = make_table(
            ["Version", "Scope", "Trained", "Samples", "Backend", "Active", "Validation false-positive rate"],
            "modelTable",
        )
        mt_lay.addWidget(self.models, 1)
        self.tabs.addTab(mod_tab, "Trained models & sensitivity")

        self.b_start.clicked.connect(self.start)
        self.b_stop.clicked.connect(self.stop)
        self.b_discard.clicked.connect(self.discard_and_restart)
        self.b_train.clicked.connect(self.train)
        self.apply_btn.clicked.connect(self.apply)
        self.refresh()

    def start(self) -> None:
        self.p.start_baseline()
        self.result.setPlainText(
            "Collecting baseline. Use the network NORMALLY (browsing, streaming, downloads). "
            f"At least {MIN_BASELINE} one-second windows with traffic are needed; more is better. "
            "Do not run attacks or tests during baseline collection."
        )
        self.refresh()

    def stop(self) -> None:
        self.p.stop_baseline()
        self.refresh()

    def discard_and_restart(self) -> None:
        self.p.start_baseline()
        self.result.setPlainText("Previous baseline discarded. Started a fresh baseline collection.")
        self.refresh()

    def train(self) -> None:
        self.b_train.setEnabled(False)
        self.result.setPlainText("Training Isolation Forest model...")
        exclude = self.exclude_flagged.isChecked()
        run_in_background(lambda: self.p.train(exclude_flagged=exclude), self._trained)

    def _trained(self, res, err) -> None:
        self.b_train.setEnabled(True)
        if err is not None:
            self.result.setPlainText(f"Training did not complete; the existing model (if any) is unchanged.\n{err}")
        else:
            v = res["network"]
            excl = res.get("excluded_windows", 0)
            excl_note = f" Excluded {excl} flagged/contaminated window(s)." if excl else ""
            warn = "" if v["meets_5pct_target"] else "\nWARNING: validation false-positive rate is above 5%; raise the margin."
            self.result.setPlainText(
                f"Trained on {res['samples']} windows.{excl_note} Validation false-positive rate at margin "
                f"{v['margin']:g}: {v['validation_false_positive_rate']:.1%}. Per-device models: "
                f"{res['device_models']}.{warn}"
            )
            self.tabs.setCurrentIndex(2)
        self.refresh()

    def apply(self) -> None:
        self.p.apply_settings(replace(self.p.settings, anomaly_margin=round(self.margin.value(), 2),
                                      anomaly_enabled=self.enabled.isChecked()))
        self.refresh()

    def refresh(self) -> None:
        m = self.p.ml_status()
        b = m["baseline"]
        samples = int(b.get("samples") or 0)
        flagged = int(b.get("flagged_windows") or 0)
        health = str(b.get("health") or "CLEAN")

        self.status.setText(
            f"Scoring: {'ACTIVE' if m['scoring'] else 'not active'}   |   backend: {m['backend']}   |   "
            f"device models: {m['device_models']}   |   baseline: {'COLLECTING' if b['collecting'] else 'idle'}, "
            f"{samples} windows, {b['devices']} devices, {flagged} flagged"
            + (f"   |   PROBLEM: {m['error']}" if m["error"] else "")
        )
        self.progress.setValue(min(samples, MIN_BASELINE))

        badge_styles = {
            "CLEAN": ("#052e16", "#16a34a", "#bbf7d0"),
            "CAUTION": ("#451a03", "#d97706", "#fde68a"),
            "CONTAMINATED": ("#450a0a", "#dc2626", "#fecaca"),
        }
        bg, bd, fg = badge_styles.get(health, badge_styles["CLEAN"])
        self.health_badge.setText(f"BASELINE: {health}")
        self.health_badge.setStyleSheet(
            f"background-color: {bg}; border: 1px solid {bd}; color: {fg}; "
            "border-radius: 6px; padding: 4px 10px; font-weight: 700;"
        )

        warns = m.get("live_warnings") or []
        if warns:
            self.warnings_box.setPlainText("\n".join(
                f"[{w['level']}] {w['title']} — {w['detail']}" for w in warns
            ))
        else:
            self.warnings_box.setPlainText("No baseline warnings. Traffic looks clean for training.")

        self.b_start.setEnabled(not b["collecting"])
        self.b_stop.setEnabled(bool(b["collecting"]))

        # Feature summary table
        feat_rows = []
        for f in m.get("feature_summary") or []:
            is_share = f["name"].endswith("_share")
            rng = f"{_fmt_num(f['min'], is_share)} – {_fmt_num(f['max'], is_share)}" if f["min"] is not None else "-"
            feat_rows.append([
                f["label"],
                f["description"],
                _fmt_num(f["latest"], is_share),
                _fmt_num(f["mean"], is_share),
                rng,
            ])
        fill_table(self.feature_table, feat_rows)

        # Device baseline table
        dev_rows = [
            [d["name"], d["mac"], str(d["windows"]), f"Yes (>= {MIN_DEVICE_SAMPLES})" if d["ready"] else f"No (need {MIN_DEVICE_SAMPLES})"]
            for d in (m.get("device_summary") or [])
        ]
        fill_table(self.dev_table, dev_rows)

        # Models table
        rows = []
        for r in self.p.registry.list_models():
            try:
                fp = json.loads(r["validation_json"] or "{}").get("validation_false_positive_rate")
            except ValueError:
                fp = None
            rows.append([r["version"], r["scope"], r["trained_at"], r["sample_count"], r["backend"],
                         "yes" if r["is_active"] else "no", f"{fp:.1%}" if isinstance(fp, float) else "-"])
        fill_table(self.models, rows)
