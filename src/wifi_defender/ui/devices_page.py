"""Devices list and Device details (SRS 4.2/4.3, plan 8.1/8.2)."""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime, timedelta

from PyQt6.QtCore import pyqtSignal
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from ..core.pipeline import MonitoringPipeline
from ..discovery.inventory_service import suggest_display_name
from ..network_control.action_service import ActionRefused
from ..network_control.capability_models import ActionType, Capability
from .background import run_in_background
from .theme import make_page_header, style_button
from .widgets import LineChart, UiHooks, fill_table, make_table, selected_id


def operator(p: MonitoringPipeline, parent: QWidget | None) -> str | None:
    """Name recorded in the audit trail; asked once, then remembered in settings."""
    name = p.settings.operator_name.strip()
    if name:
        return name
    got = UiHooks.ask_text(parent, "Administrator name", "Your name (recorded in the audit trail):")
    if got and got.strip():
        from dataclasses import replace
        p.apply_settings(replace(p.settings, operator_name=got.strip()[:64]))
        return got.strip()[:64]
    return None


def dev_row(d: dict, gateway_ip: str | None = None) -> list[str]:
    return [suggest_display_name(d, gateway_ip), d["trust_status"]
            + (" / NEEDS REVIEW" if d["needs_review"] else ""), d["enforcement_status"], d["presence_state"],
            d.get("current_ip") or "-", d.get("current_mac") or "-", d.get("vendor_estimate") or "not available",
            d["first_seen"][:19] + "Z", d["last_seen"][:19] + "Z", d.get("last_source") or "-"]


class DevicesPage(QWidget):
    open_device = pyqtSignal(str)
    HEADERS = ["Name", "Trust", "Enforcement", "Presence", "IP", "MAC", "Vendor (estimate)", "First seen", "Last seen",
               "Source"]

    def __init__(self, p: MonitoringPipeline) -> None:
        super().__init__()
        self.p = p
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(10)
        lay.addWidget(make_page_header("Devices", "Discovered devices on your network (double-click any row for details)"))
        self.scope = QLabel("")
        self.scope.setObjectName("deviceScope")
        self.scope.setWordWrap(True)
        lay.addWidget(self.scope)
        row = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search name, MAC, IP, hostname")
        self.trust = QComboBox()
        self.trust.addItems(["All trust states", "UNKNOWN", "TRUSTED", "UNTRUSTED"])
        self.presence = QComboBox()
        self.presence.addItems(["All presence", "CONNECTED", "RECENTLY_SEEN", "OFFLINE", "UNKNOWN"])
        self.review = QCheckBox("Needs review only")
        self.scan_btn = style_button(QPushButton("Scan network (active)..."), "primary")
        self.scan_btn.setObjectName("scanButton")
        for w in (self.search, self.trust, self.presence, self.review, self.scan_btn):
            row.addWidget(w)
        lay.addLayout(row)
        self.table = make_table(self.HEADERS, "deviceTable")
        lay.addWidget(self.table, 1)
        self.status = QLabel("")
        self.status.setObjectName("scanStatus")
        self.status.setWordWrap(True)
        lay.addWidget(self.status)
        self.search.textChanged.connect(self.refresh)
        self.trust.currentIndexChanged.connect(self.refresh)
        self.presence.currentIndexChanged.connect(self.refresh)
        self.review.toggled.connect(self.refresh)
        self.scan_btn.clicked.connect(self.scan)
        self.table.doubleClicked.connect(lambda _i: self._open())
        self._cancel = threading.Event()
        self.refresh()

    def _open(self) -> None:
        did = selected_id(self.table)
        if did:
            self.open_device.emit(did)

    def refresh(self) -> None:
        t = self.trust.currentText()
        pr = self.presence.currentText()
        devs = self.p.inventory.list_devices(t if t in ("UNKNOWN", "TRUSTED", "UNTRUSTED") else None,
                                             pr if not pr.startswith("All") else None, self.search.text() or None,
                                             True if self.review.isChecked() else None)
        gw = self.p.gateway_ip()
        fill_table(self.table, [dev_row(d, gw) for d in devs], [d["device_id"] for d in devs])
        auth = bool(self.p.controller.connector)
        self.scope.setText("Source: router/controller client list plus this computer's observations." if auth else
                           "These are devices OBSERVED BY THIS COMPUTER, not a confirmed list of everything on the network.")

    def scan(self) -> None:
        net = self.p.default_scan_network()
        if not self.p.settings.active_scan_enabled:
            UiHooks.info(self, "Active scan disabled", "Active scanning is off. Enable it in Settings (only on a network "
                                                       "you own or are authorised to scan).")
            return
        if not net:
            UiHooks.info(self, "Network unknown", "Start monitoring on an adapter first so the local network is known, "
                                                  "or set 'local networks' in Settings.")
            return
        if not UiHooks.confirm(self, "Scan network", f"This sends ARP requests to every address in {net} from this "
                                                     "computer. Only do this on a network you own or are authorised to "
                                                     "scan. Continue?"):
            return
        self.scan_btn.setEnabled(False)
        self.status.setText(f"Scanning {net} ...")
        self._cancel.clear()
        run_in_background(lambda: self.p.run_sweep(net, self._cancel), self._scan_done)

    def _scan_done(self, res, err) -> None:
        self.scan_btn.setEnabled(True)
        self.status.setText(f"Scan failed: {err}" if err else
                            f"Scan finished: {res.probed} addresses probed, {res.replies} devices answered "
                            "(labelled 'ARP_SWEEP').")
        self.refresh()


class DeviceDetailWidget(QWidget):
    def __init__(self, p: MonitoringPipeline) -> None:
        super().__init__()
        self.p, self.device_id = p, None
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(10)
        lay.addWidget(make_page_header("Device details", "Identity evidence, trust audit trail, activity chart, and network actions"))
        self.header = QLabel("Select a device on the Devices screen (double-click) to see it here.")
        self.header.setObjectName("deviceHeader")
        self.header.setWordWrap(True)
        lay.addWidget(self.header)
        self.review_banner = QLabel("")
        self.review_banner.setObjectName("reviewBanner")
        self.review_banner.setWordWrap(True)
        lay.addWidget(self.review_banner)
        top = QHBoxLayout()
        self.name_edit = QLineEdit()
        self.name_edit.setPlaceholderText("Friendly name")
        self.save_btn = QPushButton("Save name and notes")
        self.save_btn.setObjectName("saveDevice")
        self.notes = QPlainTextEdit()
        self.notes.setMaximumHeight(60)
        top.addWidget(self.name_edit)
        top.addWidget(self.save_btn)
        lay.addLayout(top)
        lay.addWidget(self.notes)
        self.tabs = QTabWidget()
        lay.addWidget(self.tabs, 1)
        # identity
        idt = QWidget()
        il = QVBoxLayout(idt)
        self.ident = make_table(["Type", "Value", "Source", "Confidence", "First seen", "Last seen"], "identTable")
        self.obs = make_table(["Observed at", "Source", "IP", "MAC", "Hostname", "Controller id"], "obsTable")
        il.addWidget(QLabel("Identifiers (history is kept; identity is never inferred from a name or IP alone):"))
        il.addWidget(self.ident)
        il.addWidget(QLabel("Observation history (recorded when something changed):"))
        il.addWidget(self.obs)
        self.tabs.addTab(idt, "Identity")
        # trust
        tw = QWidget()
        tl = QVBoxLayout(tw)
        btns = QHBoxLayout()
        self.b_approve, self.b_untrust, self.b_revoke, self.b_clear = (QPushButton("Approve as Trusted"),
                                                                       QPushButton("Mark Untrusted"),
                                                                       QPushButton("Revoke trust"),
                                                                       QPushButton("Identity reviewed"))
        for b, n in ((self.b_approve, "approveBtn"), (self.b_untrust, "untrustBtn"), (self.b_revoke, "revokeBtn"),
                     (self.b_clear, "clearReviewBtn")):
            b.setObjectName(n)
            btns.addWidget(b)
        tl.addLayout(btns)
        self.trust_hist = make_table(["Time", "From", "To", "By", "Source", "Reason"], "trustHistory")
        tl.addWidget(self.trust_hist)
        self.tabs.addTab(tw, "Trust")
        # activity
        aw = QWidget()
        al = QVBoxLayout(aw)
        self.chart = LineChart("Packets per minute (this device, last 2 hours)", "pkts/min")
        self.activity_note = QLabel("")
        self.activity_note.setWordWrap(True)
        al.addWidget(self.chart)
        al.addWidget(self.activity_note)
        self.tabs.addTab(aw, "Activity")
        # events
        self.events = make_table(["Time", "Severity", "Category", "Rule", "Status", "Summary"], "devEvents")
        self.tabs.addTab(self.events, "Events")
        # actions
        xw = QWidget()
        xl = QVBoxLayout(xw)
        self.access_note = QLabel("")
        self.access_note.setWordWrap(True)
        xl.addWidget(self.access_note)
        xb = QHBoxLayout()
        self.b_disc, self.b_block, self.b_unblock = (QPushButton("Request disconnect"), QPushButton("Request block"),
                                                     QPushButton("Request unblock"))
        for b, n in ((self.b_disc, "disconnectBtn"), (self.b_block, "blockBtn"), (self.b_unblock, "unblockBtn")):
            b.setObjectName(n)
            xb.addWidget(b)
        xl.addLayout(xb)
        self.manual = QPlainTextEdit()
        self.manual.setReadOnly(True)
        self.manual.setObjectName("manualText")
        self.b_manual = QPushButton("I applied this block manually on the router (recorded as UNVERIFIED)")
        self.b_manual.setObjectName("manualBtn")
        xl.addWidget(QLabel("Manual Block Assistant (works with any router):"))
        xl.addWidget(self.manual)
        xl.addWidget(self.b_manual)
        self.act_hist = make_table(["Requested", "Action", "By", "Status", "Details"], "actionHistory")
        xl.addWidget(self.act_hist)
        self.tabs.addTab(xw, "Network actions")
        self.save_btn.clicked.connect(self.save_meta)
        self.b_approve.clicked.connect(lambda: self.trust_action("approve"))
        self.b_untrust.clicked.connect(lambda: self.trust_action("untrust"))
        self.b_revoke.clicked.connect(lambda: self.trust_action("revoke"))
        self.b_clear.clicked.connect(lambda: self.trust_action("clear"))
        self.b_disc.clicked.connect(lambda: self.net_action(ActionType.DISCONNECT))
        self.b_block.clicked.connect(lambda: self.net_action(ActionType.BLOCK))
        self.b_unblock.clicked.connect(lambda: self.net_action(ActionType.UNBLOCK))
        self.b_manual.clicked.connect(self.manual_block)
        self.set_device(None)

    def set_device(self, device_id: str | None) -> None:
        self.device_id = device_id
        self.refresh()

    def _enable(self, on: bool) -> None:
        for w in (self.save_btn, self.b_approve, self.b_untrust, self.b_revoke, self.b_clear, self.b_manual):
            w.setEnabled(on)

    def refresh(self) -> None:
        d = self.p.inventory.get_device(self.device_id) if self.device_id else None
        self._enable(d is not None)
        if d is None:
            for b in (self.b_disc, self.b_block, self.b_unblock):
                b.setEnabled(False)
            return
        p, did = self.p, d["device_id"]
        self.header.setText(
            f"{suggest_display_name(d, p.gateway_ip())}   |   MAC {d.get('current_mac') or '-'}   |   "
            f"IP {d.get('current_ip') or '-'}   |   Trust: {d['trust_status']}   |   Enforcement: {d['enforcement_status']}   |   "
            f"Presence: {d['presence_state']}   |   Vendor estimate: {d.get('vendor_estimate') or 'not available'}   |   "
            f"Identity confidence: {d['identity_confidence']}   |   Last source: {d.get('last_source') or '-'}"
            + ("   |   This computer" if d["is_self"] else ""))
        self.review_banner.setText("NEEDS REVIEW: " + (d.get("notes") or "identity evidence is ambiguous.")
                                   if d["needs_review"] else "")
        if not self.name_edit.hasFocus():
            self.name_edit.setText(d.get("display_name") or "")
        if not self.notes.hasFocus():
            self.notes.setPlainText(d.get("notes") or "")
        ids = p.inventory.identifiers(did)
        fill_table(self.ident, [[i["identifier_type"], i["identifier_value"], i["source"], i["confidence"],
                                 i["first_seen"][:19], i["last_seen"][:19]] for i in ids])
        obs = p.inventory.observations(did)
        fill_table(self.obs, [[o["observed_at"][:19], o["source"], o["observed_ip"] or "-", o["observed_mac"] or "-",
                               o["hostname"] or "-", o["controller_client_id"] or "-"] for o in obs])
        h = p.trust.history(did)
        fill_table(self.trust_hist, [[x["event_time"][:19], x["previous_state"], x["new_state"], x["actor"],
                                      x["decision_source"], x["reason"] or ""] for x in h])
        self.b_revoke.setEnabled(d["trust_status"] == "TRUSTED")
        self.b_clear.setEnabled(bool(d["needs_review"]))
        since = (datetime.now(UTC) - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        rows = p.activity.series(did, since)
        self.chart.set_series({"packets": [float(r["packet_count"]) for r in rows],
                               "inbound": [float(r["packets_in"] or 0) for r in rows]})
        self.activity_note.setText(
            "Source: packets observed by THIS computer (direction from link/IP headers). Router counters are not mixed in. "
            + (f"{len(rows)} one-minute samples." if rows else "No packet activity recorded for this device yet "
                                                              "(it may not be visible to this computer)."))
        ev = p.alerts.search(device_id=did, limit=200)
        fill_table(self.events, [[e["first_seen"][:19], e["severity"], e["category"], e["rule_id"], e["status"],
                                  e["description"][:140]] for e in ev])
        cs = p.controller.status()
        caps = cs.capabilities
        if not cs.configured:
            self.access_note.setText("No router/controller connector is configured, so disconnect/block/unblock are "
                                     "unavailable. Use the Manual Block Assistant below.")
        else:
            self.access_note.setText(f"Controller: {cs.name}. Supported here: "
                                     f"{', '.join(c.value for c in caps) or 'nothing'}.")
        for b, cap in ((self.b_disc, Capability.DISCONNECT), (self.b_block, Capability.BLOCK),
                       (self.b_unblock, Capability.UNBLOCK)):
            ok = cs.configured and cap in caps and not d["is_self"]
            b.setEnabled(ok)
            b.setToolTip("" if ok else "Not available: no connector, capability not supported, or this is the monitoring computer")
        self.manual.setPlainText(p.actions.manual_instructions(did))
        hist = p.actions.history(did)
        fill_table(self.act_hist, [[a["requested_at"][:19], a["action"], a["requested_by"], a["status"],
                                    a["details"] or ""] for a in hist])

    def save_meta(self) -> None:
        if self.device_id:
            self.p.inventory.set_name(self.device_id, self.name_edit.text())
            self.p.inventory.set_notes(self.device_id, self.notes.toPlainText())
            self.refresh()

    def trust_action(self, what: str) -> None:
        if not self.device_id:
            return
        who = operator(self.p, self)
        if not who:
            return
        if what == "clear":
            self.p.trust.clear_review(self.device_id, who)
        else:
            reason = UiHooks.ask_text(self, "Reason", "Reason / note (optional):")
            if reason is None:
                return
            {"approve": self.p.trust.approve, "untrust": self.p.trust.mark_untrusted,
             "revoke": self.p.trust.revoke}[what](self.device_id, who, reason)
        self.refresh()

    def net_action(self, action: ActionType) -> None:
        if not self.device_id:
            return
        d = self.p.inventory.get_device(self.device_id)
        ev = self.p.actions.evidence(d)
        text = (f"{action.value} this device?\n\nName: {ev['name'] or '(unnamed)'}\nMAC: {ev['mac']}\nIP: {ev['ip']}\n"
                f"Identity confidence: {ev['identity_confidence']}\nTrust: {ev['trust_status']}\n"
                f"Controller client id: {ev['controller_client_id'] or 'not mapped yet'}\n\n"
                "Impact: the router/controller will be asked to "
                + {"DISCONNECT": "disconnect it now (it may reconnect).", "BLOCK": "block it from the network.",
                   "UNBLOCK": "remove the block."}[action.value]
                + " It will only show as BLOCKED if the controller CONFIRMS it. This action is recorded in the audit log.")
        if not UiHooks.confirm(self, "Confirm network action", text):
            return
        who = operator(self.p, self)
        if not who:
            return
        try:
            out = self.p.actions.request(self.device_id, action, who, True)
            UiHooks.info(self, "Result", f"{action.value}: {out.status.value}\n{out.details}")
        except ActionRefused as exc:
            UiHooks.warn(self, "Not done", str(exc))
        self.refresh()

    def manual_block(self) -> None:
        if not self.device_id:
            return
        who = operator(self.p, self)
        if who and UiHooks.confirm(self, "Record manual block", "Record that YOU blocked this device on the router. It "
                                                                "will be marked UNVERIFIED, not Blocked. Continue?"):
            self.p.actions.record_manual_block(self.device_id, who)
            self.refresh()


__all__ = ["DeviceDetailWidget", "DevicesPage", "operator", "json"]
