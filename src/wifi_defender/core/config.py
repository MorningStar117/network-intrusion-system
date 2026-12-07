"""Application settings: typed, validated, saved atomically as JSON.

Router credentials and tokens must NEVER be added here (plan section 3.5). Only a reference
to a protected credential store may be kept, and that arrives with the router phase.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any

from .exceptions import ConfigError

log = logging.getLogger(__name__)

UNKNOWN_DEVICE_POLICIES = ("alert_only",)
CONNECTORS = ("none", "mock")  # restrictive policies need a router (OD-06)
LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")
_MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")


@dataclass
class Settings:
    # capture
    iface: str = ""
    bpf_filter: str = ""
    # detector context
    gateway_ip: str = ""
    trusted_ips: list[str] = field(default_factory=list)  # exempt from DoS rules (e.g. this PC)
    trusted_macs: list[str] = field(default_factory=list)
    # detector thresholds
    alert_cooldown_s: float = 30.0
    dos_pps_threshold: int = 3000
    dos_syn_threshold: int = 100
    dos_icmp_threshold: int = 300
    dns_response_threshold: int = 100
    dns_conflict_window_s: float = 5.0
    arp_max_ips_per_mac: int = 5
    # anomaly model
    anomaly_enabled: bool = True
    anomaly_margin: float = 0.05
    baseline_seconds: int = 300
    # policy / notifications / retention
    local_networks: list[str] = field(default_factory=list)   # CIDRs; empty = /24 of the adapter
    active_scan_enabled: bool = False                       # opt-in active ARP sweep (Tier 1)
    connector: str = "none"                                 # router connector: none | mock
    controller_poll_s: int = 30
    oui_file: str = ""                                      # optional user-supplied IEEE OUI list
    store_dns_names: bool = True                            # privacy: keep queried names in alerts
    unknown_device_policy: str = "alert_only"
    tray_notifications: bool = True
    notify_min_severity: str = "MEDIUM"                     # new-device alerts always notify
    retention_events_days: int = 365
    retention_activity_days: int = 30
    retention_observations_days: int = 180
    operator_name: str = ""                                 # recorded in the audit trail
    first_run_done: bool = False
    log_level: str = "INFO"

    # ---- validation ----------------------------------------------------
    def problems(self) -> list[str]:
        """Return every validation problem (empty list = valid)."""
        out: list[str] = []

        def ip_ok(value: str) -> bool:
            try:
                ipaddress.ip_address(value)
                return True
            except ValueError:
                return False

        if self.gateway_ip and not ip_ok(self.gateway_ip):
            out.append(f"gateway_ip '{self.gateway_ip}' is not a valid IP address")
        for ip in self.trusted_ips:
            if not isinstance(ip, str) or not ip_ok(ip):
                out.append(f"trusted_ips entry {ip!r} is not a valid IP address")
        for mac in self.trusted_macs:
            if not isinstance(mac, str) or not _MAC_RE.match(mac.lower()):
                out.append(f"trusted_macs entry {mac!r} is not a valid MAC (aa:bb:cc:dd:ee:ff)")
        for net in self.local_networks:
            try:
                ipaddress.ip_network(net, strict=False)
            except (ValueError, TypeError):
                out.append(f"local_networks entry {net!r} is not a valid CIDR (e.g. 192.168.1.0/24)")
        if self.connector not in CONNECTORS:
            out.append(f"connector must be one of {CONNECTORS}")
        int_rules: dict[str, tuple[int, int]] = {
            "controller_poll_s": (5, 3600),
            "dos_pps_threshold": (1, 10_000_000),
            "dos_syn_threshold": (1, 10_000_000),
            "dos_icmp_threshold": (1, 10_000_000),
            "dns_response_threshold": (1, 10_000_000),
            "arp_max_ips_per_mac": (2, 1000),
            "baseline_seconds": (30, 86_400),
            "retention_events_days": (1, 3650),
            "retention_activity_days": (1, 3650),
            "retention_observations_days": (1, 3650),
        }
        for name, (lo, hi) in int_rules.items():
            v = getattr(self, name)
            if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
                out.append(f"{name} must be a whole number between {lo} and {hi} (got {v!r})")
        float_rules: dict[str, tuple[float, float]] = {
            "alert_cooldown_s": (0.0, 86_400.0),
            "dns_conflict_window_s": (0.1, 600.0),
            "anomaly_margin": (0.0, 0.5),
        }
        for name, (flo, fhi) in float_rules.items():
            v = getattr(self, name)
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not flo <= v <= fhi:
                out.append(f"{name} must be a number between {flo} and {fhi} (got {v!r})")
        for name in ("anomaly_enabled", "tray_notifications", "active_scan_enabled", "store_dns_names", "first_run_done"):
            if not isinstance(getattr(self, name), bool):
                out.append(f"{name} must be true or false")
        if self.unknown_device_policy not in UNKNOWN_DEVICE_POLICIES:
            out.append(
                f"unknown_device_policy must be one of {UNKNOWN_DEVICE_POLICIES} "
                "(automatic blocking is not available in this release)"
            )
        if self.notify_min_severity not in ("INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"):
            out.append("notify_min_severity must be INFORMATIONAL, LOW, MEDIUM, HIGH or CRITICAL")
        if not isinstance(self.operator_name, str) or len(self.operator_name) > 64:
            out.append("operator_name must be text of at most 64 characters")
        if self.log_level not in LOG_LEVELS:
            out.append(f"log_level must be one of {LOG_LEVELS}")
        return out

    def validate(self) -> None:
        problems = self.problems()
        if problems:
            raise ConfigError(problems)

    # ---- persistence ---------------------------------------------------
    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Settings:
        """Build from a dict, ignoring unknown keys, then validate."""
        names = {f.name for f in fields(cls)}
        settings = cls(**{k: v for k, v in data.items() if k in names})
        settings.validate()
        return settings

    @classmethod
    def load(cls, path: Path) -> tuple[Settings, str | None]:
        """Load settings. Never raises: a missing file gives defaults; an unreadable or
        invalid file is moved aside to *.bad and defaults are used.

        Returns (settings, warning). `warning` is a message for the UI/log, or None.
        """
        if not path.exists():
            return cls(), None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("settings file must contain a JSON object")
            return cls.from_dict(data), None
        except (OSError, ValueError, TypeError, ConfigError) as exc:
            bad = path.with_suffix(path.suffix + ".bad")
            try:
                os.replace(path, bad)
                where = f"original kept as {bad.name}"
            except OSError:
                where = "original could not be moved aside"
            msg = f"Settings file was invalid ({exc}); defaults restored, {where}."
            log.warning(msg)
            return cls(), msg

    def save(self, path: Path) -> None:
        """Validate, then write atomically (temp file + replace)."""
        self.validate()
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(asdict(self), indent=2), encoding="utf-8")
        os.replace(tmp, path)
