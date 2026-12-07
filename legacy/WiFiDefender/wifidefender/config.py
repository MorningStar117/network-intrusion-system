"""User settings, stored as JSON in %APPDATA%\\WiFiDefender."""
import json
import os
from dataclasses import dataclass, field, asdict, fields


def app_dir() -> str:
    base = os.environ.get("APPDATA") or os.path.expanduser("~")
    path = os.path.join(base, "WiFiDefender")
    os.makedirs(path, exist_ok=True)
    return path


@dataclass
class Settings:
    iface: str = ""
    bpf_filter: str = ""
    gateway_ip: str = ""                       # set to enable CRITICAL gateway-spoof alerts
    ignore_sources: list = field(default_factory=list)   # IPs exempt from DoS rules (e.g. this PC)
    alert_cooldown: float = 30.0               # seconds between identical alerts
    dos_pps_threshold: int = 3000              # packets/second from one source
    dos_syn_threshold: int = 100               # TCP SYN (no ACK) per second from one source
    dos_icmp_threshold: int = 300              # ICMP packets/second from one source
    dns_response_threshold: int = 100          # DNS responses/second from one server
    dns_conflict_window: float = 5.0           # seconds
    arp_max_ips_per_mac: int = 5
    anomaly_enabled: bool = True
    anomaly_margin: float = 0.05               # larger = fewer ML alerts
    baseline_seconds: int = 300
    tray_notifications: bool = True

    @property
    def db_path(self) -> str:
        return os.path.join(app_dir(), "alerts.db")

    @property
    def model_path(self) -> str:
        return os.path.join(app_dir(), "baseline_model.joblib")

    @staticmethod
    def _file() -> str:
        return os.path.join(app_dir(), "settings.json")

    @classmethod
    def load(cls) -> "Settings":
        try:
            with open(cls._file(), "r", encoding="utf-8") as fh:
                data = json.load(fh)
            names = {f.name for f in fields(cls)}
            return cls(**{k: v for k, v in data.items() if k in names})
        except (OSError, ValueError, TypeError):
            return cls()

    def save(self) -> None:
        with open(self._file(), "w", encoding="utf-8") as fh:
            json.dump(asdict(self), fh, indent=2)
