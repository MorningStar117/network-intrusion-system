"""Live monitoring: adapter, Start/Stop, honest counters, rates, protocol mix, top talkers (FR-003/005/007/030/031)."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable

from PyQt6.QtCore import QTimer
from PyQt6.QtWidgets import QComboBox, QGridLayout, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget

from ..capture.adapter_manager import AdapterInfo, list_adapters
from ..capture.capture_service import CaptureState
from ..core.pipeline import MonitoringPipeline
from .background import run_in_background
from .theme import make_card, make_page_header, style_button
from .widgets import LineChart, ShareBars

LIMITS = (
    "Captured = handed over by the adapter. Processed = analysed. Dropped = discarded because analysis could not "
    "keep up (never silent). Unsupported = not ARP/IPv4 (e.g. IPv6). Only traffic visible to this computer is counted.")


class LiveMonitoringPage(QWidget):
    def __init__(self, pipeline: MonitoringPipeline, adapters_provider: Callable[[], list[AdapterInfo]] | None = None,
                 poll_ms: int = 500) -> None:
        super().__init__()
        self.p, self.service, self._provider = pipeline, pipeline.capture, adapters_provider
        self._adapters: list[AdapterInfo] = []
        self._last_processed, self._busy = 0, False
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(10)
        lay.addWidget(make_page_header("Live monitoring", "Select a network adapter to capture and analyse live Wi-Fi traffic"))
        ctrl_card, c_lay = make_card("CAPTURE CONTROL")
        row = QHBoxLayout()
        self.adapter_box = QComboBox()
        self.adapter_box.setObjectName("adapterBox")
        self.refresh_btn = QPushButton("Refresh adapters")
        self.toggle_btn = style_button(QPushButton("Start monitoring"), "primary")
        self.toggle_btn.setObjectName("toggleButton")
        self.toggle_btn.setEnabled(False)
        row.addWidget(QLabel("Adapter:"))
        row.addWidget(self.adapter_box, 1)
        row.addWidget(self.refresh_btn)
        row.addWidget(self.toggle_btn)
        c_lay.addLayout(row)
        self.state_label = QLabel("State: STOPPED")
        self.state_label.setObjectName("stateLabel")
        self.error_label = QLabel("")
        self.error_label.setObjectName("errorLabel")
        self.error_label.setWordWrap(True)
        c_lay.addWidget(self.state_label)
        c_lay.addWidget(self.error_label)
        lay.addWidget(ctrl_card)

        stats_card, s_lay = make_card("LIVE COUNTERS")
        grid = QGridLayout()
        self.values: dict[str, QLabel] = {}
        for i, name in enumerate(["Captured", "Processed", "Dropped", "Unsupported", "Errors", "Queue", "Rate (packets/s)"]):
            grid.addWidget(QLabel(name + ":"), i % 4, (i // 4) * 2)
            lbl = QLabel("0")
            lbl.setObjectName("value_" + name.split()[0].lower())
            lbl.setStyleSheet("font-weight: 700; color: #38bdf8;")
            self.values[name] = lbl
            grid.addWidget(lbl, i % 4, (i // 4) * 2 + 1)
        s_lay.addLayout(grid)
        lay.addWidget(stats_card)

        self.rate_chart = LineChart("Packets and bytes/1000 per second (last 2 minutes)", "per s")
        self.proto = ShareBars()
        self.talkers = QLabel("")
        self.talkers.setObjectName("topTalkers")
        self.talkers.setWordWrap(True)
        for w in (self.rate_chart, self.proto, self.talkers):
            lay.addWidget(w)
        note = QLabel(LIMITS)
        note.setObjectName("visibilityNotice")
        note.setWordWrap(True)
        lay.addWidget(note)
        self.refresh_btn.clicked.connect(self.load_adapters)
        self.toggle_btn.clicked.connect(self.toggle)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)
        self.timer.start(poll_ms)
        self.load_adapters()

    def load_adapters(self) -> None:
        self.refresh_btn.setEnabled(False)
        run_in_background(lambda: list_adapters(self._provider), self._adapters_loaded)

    def _adapters_loaded(self, adapters, error) -> None:
        self.refresh_btn.setEnabled(True)
        self.adapter_box.clear()
        if error is not None:
            self.error_label.setText(f"Could not list adapters: {error}")
            return
        self._adapters = list(adapters or [])
        self.p.set_adapters(self._adapters)
        for a in self._adapters:
            self.adapter_box.addItem(a.label, a.name)
        self._update_buttons()

    def toggle(self) -> None:
        if self._busy:
            return
        running = self.service.stats().state in (CaptureState.RUNNING, CaptureState.STARTING)
        self._busy = True
        self.toggle_btn.setEnabled(False)
        if running:
            run_in_background(self.service.stop, self._action_done)
        else:
            idx = self.adapter_box.currentIndex()
            adapter = self._adapters[idx] if 0 <= idx < len(self._adapters) else None
            self.p.set_adapter(adapter)
            iface = self.adapter_box.currentData()
            bpf = self.p.settings.bpf_filter
            run_in_background(lambda: self.service.start(iface, bpf), self._action_done)

    def _action_done(self, _r, _e) -> None:
        self._busy = False       # an error shows via stats(): state FAILED + message
        self.refresh()

    def _update_buttons(self) -> None:
        running = self.service.stats().state in (CaptureState.RUNNING, CaptureState.STARTING)
        self.toggle_btn.setText("Stop monitoring" if running else "Start monitoring")
        self.toggle_btn.setEnabled(not self._busy and (running or self.adapter_box.count() > 0))
        self.adapter_box.setEnabled(not running)

    def refresh(self) -> None:
        st = self.service.stats()
        self.state_label.setText(f"State: {st.state.value}")
        self.error_label.setText(f"Capture problem: {st.error}" if st.error else "")
        v = self.values
        v["Captured"].setText(str(st.captured))
        v["Processed"].setText(str(st.processed))
        v["Dropped"].setText(str(st.dropped))
        v["Unsupported"].setText(str(st.unsupported))
        v["Errors"].setText(str(st.errors + st.sink_errors))
        v["Queue"].setText(f"{st.queue_depth} / {st.queue_capacity}")
        interval = max(self.timer.interval(), 1) / 1000
        v["Rate (packets/s)"].setText(f"{(st.processed - self._last_processed) / interval:.0f}")
        self._last_processed = st.processed
        wins = self.p.aggregator.recent(120)
        self.rate_chart.set_series({"packets": [float(w.packets) for w in wins],
                                    "KB": [w.bytes / 1000 for w in wins]})
        recent = wins[-60:]
        self.proto.set_values({"ARP": sum(w.arp for w in recent), "DNS": sum(w.dns for w in recent),
                               "TCP": sum(w.tcp for w in recent), "UDP": sum(w.udp for w in recent),
                               "ICMP": sum(w.icmp for w in recent)})
        src: Counter[str] = Counter()
        dst: Counter[str] = Counter()
        for w in recent:
            src.update(dict(w.top_sources))
            dst.update(dict(w.top_destinations))
        self.talkers.setText("Top visible sources (last minute): " + (", ".join(f"{k} ({n})" for k, n in src.most_common(5))
                                                                      or "none yet")
                             + "\nTop visible destinations: " + (", ".join(f"{k} ({n})" for k, n in dst.most_common(5))
                                                                  or "none yet"))
        self._update_buttons()
        bar = self.window().statusBar() if hasattr(self.window(), "statusBar") else None
        if bar is not None:
            bar.showMessage(f"Monitoring: {st.state.value.lower()}")
