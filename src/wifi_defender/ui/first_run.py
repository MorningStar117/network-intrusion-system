"""First-run scope / privacy / visibility notice (UC-01)."""

from __future__ import annotations

from PyQt6.QtWidgets import QCheckBox, QDialog, QDialogButtonBox, QLabel, QVBoxLayout

from .main_notice import VISIBILITY_NOTICE

TEXT = (
    "<h2>Welcome to Wi-Fi Defender</h2>"
    "<p><b>Authorised use only.</b> Use this only on networks you own or have written permission to monitor.</p>"
    "<p><b>What it does.</b> Watches traffic visible to this computer for ARP spoofing, DNS anomalies and DoS-like "
    "behaviour, keeps an inventory of devices it observes, and alerts you. It is a detection and awareness tool.</p>"
    "<p><b>Privacy.</b> It stores metadata only (addresses, ports, protocol counts, DNS names if enabled). It never stores "
    "packet contents, passwords or decrypted data. IP/MAC addresses and traffic patterns can still be sensitive.</p>"
    "<p><b>Any router.</b> Works without router credentials. Blocking a device needs a router connector or is done manually "
    "in your router's own admin page; this app never attacks the network to remove devices.</p>"
    f"<p>{VISIBILITY_NOTICE}</p>"
    "<p><b>Npcap</b> (a separate install) is required for live capture.</p>")


class FirstRunDialog(QDialog):
    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Wi-Fi Defender - first run")
        lay = QVBoxLayout(self)
        lbl = QLabel(TEXT)
        lbl.setWordWrap(True)
        lay.addWidget(lbl)
        self.check = QCheckBox("I understand, and I am authorised to monitor this network")
        lay.addWidget(self.check)
        self.buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        self.buttons.button(QDialogButtonBox.StandardButton.Ok).setEnabled(False)
        self.check.toggled.connect(self.buttons.button(QDialogButtonBox.StandardButton.Ok).setEnabled)
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)
        lay.addWidget(self.buttons)
