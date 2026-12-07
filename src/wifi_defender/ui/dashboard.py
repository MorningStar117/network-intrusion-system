"""Dashboard: real status only (plan 8.1)."""

from __future__ import annotations

from PyQt6.QtWidgets import QGridLayout, QHBoxLayout, QLabel, QVBoxLayout, QWidget

from .. import __version__
from ..core.pipeline import MonitoringPipeline
from .main_notice import VISIBILITY_NOTICE
from .theme import make_card, make_page_header
from .widgets import LineChart


class DashboardPage(QWidget):
    def __init__(self, p: MonitoringPipeline, demo: bool = False) -> None:
        super().__init__()
        self.p, self.demo = p, demo
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)
        lay.addWidget(make_page_header("Dashboard", "Real-time overview of capture, devices, incidents, and anomaly detection"))

        self.banner = QLabel("DEMO MODE: all traffic is SIMULATED and stored in a separate demo database. "
                             "It is not your network." if demo else "")
        self.banner.setObjectName("demoBanner")
        self.banner.setWordWrap(True)
        lay.addWidget(self.banner)

        self.labels: dict[str, QLabel] = {}
        kpi_grid = QGridLayout()
        kpi_grid.setSpacing(10)
        kpi_defs = [
            ("monitoring", "CAPTURE STATUS"),
            ("devices", "DEVICES OBSERVED"),
            ("incidents", "OPEN INCIDENTS"),
            ("model", "ANOMALY MODEL"),
        ]
        for idx, (key, title) in enumerate(kpi_defs):
            card, c_lay = make_card(title, "kpiCard")
            lb = QLabel("")
            lb.setObjectName("dash_" + key)
            lb.setWordWrap(True)
            self.labels[key] = lb
            c_lay.addWidget(lb)
            c_lay.addStretch(1)
            kpi_grid.addWidget(card, idx // 2, idx % 2)
        lay.addLayout(kpi_grid)

        mid = QHBoxLayout()
        mid.setSpacing(10)
        chart_card, ch_lay = make_card("TRAFFIC RATE")
        self.chart = LineChart("Packets per second (last 2 minutes)", "pkt/s")
        self.chart.setMinimumHeight(185)
        ch_lay.addWidget(self.chart, 1)
        mid.addWidget(chart_card, 3)

        info_card, in_lay = make_card("SYSTEM & ROUTER")
        for key in ("router", "health", "app"):
            lb = QLabel("")
            lb.setObjectName("dash_" + key)
            lb.setWordWrap(True)
            self.labels[key] = lb
            in_lay.addWidget(lb)
        in_lay.addStretch(1)
        mid.addWidget(info_card, 2)
        lay.addLayout(mid)

        ev_card, ev_lay = make_card("RECENT EVENTS")
        self.recent = QLabel("")
        self.recent.setObjectName("dash_recent")
        self.recent.setWordWrap(True)
        ev_lay.addWidget(self.recent)
        lay.addWidget(ev_card)

        notice = QLabel(VISIBILITY_NOTICE)
        notice.setObjectName("visibilityNotice")
        notice.setWordWrap(True)
        lay.addWidget(notice)
        lay.addStretch(1)
        self.refresh()

    def refresh(self) -> None:
        p, L = self.p, self.labels
        st = p.capture.stats()
        L["monitoring"].setText(f"Monitoring: {st.state.value}" + (f" on {st.iface}" if st.iface else "")
                                + (f"\nProblem: {st.error}" if st.error else ""))
        c = p.inventory.counts()
        L["devices"].setText(f"Devices observed: {c['total']}\nTrusted {c['TRUSTED']} · Unknown {c['UNKNOWN']} · "
                             f"Untrusted {c['UNTRUSTED']} · Review {c['needs_review']} · Blocked {c['blocked']}\n"
                             + ("Observed by this computer only." if not p.controller.connector else
                                "Router/controller client list is in use."))
        a = p.alerts.counts()
        L["incidents"].setText(f"Open incidents: {a['open_total']}\nCritical {a['CRITICAL']} · High {a['HIGH']} · "
                               f"Medium {a['MEDIUM']} · Low {a['LOW']} · Info {a['INFORMATIONAL']}")
        cs = p.controller.status()
        L["router"].setText("Router/controller: " + (
            f"{cs.name}" + (" - reachable" if cs.reachable else " - not verified" if cs.reachable is None else " - UNREACHABLE")
            if cs.configured else "none configured (passive monitoring + Manual Block Assistant; "
                                  "router-dependent actions are unavailable)"))
        m = p.ml_status()
        L["model"].setText("Anomaly model: " + ("ACTIVE" if m["scoring"] else "not active")
                           + (f"\n{m['backend']} ({m['active']['sample_count']} baseline windows)" if m["active"] else "")
                           + (f"\nProblem: {m['error']}" if m["error"] else ""))
        L["health"].setText(f"Pipeline: captured {st.captured}, processed {st.processed}, dropped {st.dropped}, "
                            f"queue {st.queue_depth}/{st.queue_capacity}, pipeline errors {p.stage_errors}, "
                            f"detector errors {p.engine.diagnostics.errors}")
        L["app"].setText(f"Wi-Fi Defender {__version__}   |   log: {p.ctx.log_file}")
        wins = p.aggregator.recent(120)
        self.chart.set_series({"packets/s": [float(w.packets) for w in wins]})
        ev = p.alerts.search(limit=6)
        self.recent.setText("\n".join(
            f"[{e['severity']}] {e['first_seen'][11:19]}Z  {e['category']}: {e['description'][:110]}" for e in ev)
            if ev else "No events recorded yet.")
