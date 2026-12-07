"""Baseline collection (SRS FR-058). Stored as .npz (no pickle) so it can be reloaded safely."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

import numpy as np

from ..analytics.feature_extraction import DEVICE_FEATURE_NAMES, FEATURE_NAMES

FEATURE_METADATA: dict[str, tuple[str, str]] = {
    "packet_count": ("Packets / sec", "Overall traffic rate on your Wi-Fi each second"),
    "byte_count": ("Bytes / sec", "Total data volume per second"),
    "mean_packet_size": ("Avg packet size (B)", "Typical packet size (small = scans/acks, large = video/downloads)"),
    "distinct_sources": ("Active senders", "How many local IPs/devices send traffic per second"),
    "distinct_destinations": ("Active destinations", "How many endpoints/servers are contacted per second"),
    "arp_share": ("ARP share", "Fraction of ARP packets (high spikes can mean ARP scans or spoofing)"),
    "dns_share": ("DNS share", "Fraction of DNS lookups (high spikes can mean DNS floods/tunneling)"),
    "tcp_share": ("TCP share", "Fraction of TCP traffic (web, HTTPS, apps)"),
    "udp_share": ("UDP share", "Fraction of UDP traffic (video calls, streaming, DNS)"),
    "syn_share": ("SYN-only share", "Fraction of new TCP connection attempts (high = port scan / SYN flood)"),
    "busiest_source_share": ("Top sender share", "How much traffic comes from the single busiest device"),
}


class BaselineCollector:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.collecting = False
        self.started: float | None = None
        self.ended: float | None = None
        self._net: list[list[float]] = []
        self._net_ts: list[float] = []
        self._dev: dict[str, list[list[float]]] = {}
        self._alerts: list[tuple[float, str, str, str]] = []
        self._flagged: set[int] = set()

    def start(self, now: float) -> None:
        with self._lock:
            self.collecting, self.started, self.ended = True, now, None
            self._net, self._net_ts, self._dev = [], [], {}
            self._alerts, self._flagged = [], set()

    def stop(self, now: float) -> None:
        with self._lock:
            self.collecting, self.ended = False, now

    def add_network(self, vec: list[float], ts: float | None = None) -> None:
        with self._lock:
            if self.collecting:
                idx = len(self._net)
                self._net.append(vec)
                self._net_ts.append(ts if ts is not None else float(idx))
                # Flag obvious attack-like statistical spikes (SYN flood / ARP storm)
                # Indices: 0=packet_count, 5=arp_share, 9=syn_share, 10=busiest_source_share
                if (len(vec) >= 11 and (
                        vec[9] > 0.40 or vec[5] > 0.35
                        or (vec[0] > 200 and vec[10] > 0.92 and vec[9] > 0.20))):
                    self._flagged.add(idx)

    def record_alert(self, ts: float, severity: str, category: str, description: str) -> None:
        """Record a rule-based security alert that fired during baseline collection."""
        with self._lock:
            if not self.collecting:
                return
            self._alerts.append((ts, severity, category, description))
            # Flag windows within +-5 seconds of this alert
            for idx, w_ts in enumerate(self._net_ts):
                if abs(w_ts - ts) <= 5.0:
                    self._flagged.add(idx)
            if self._net:
                self._flagged.add(len(self._net) - 1)

    def add_device(self, mac: str, vec: list[float]) -> None:
        with self._lock:
            if self.collecting:
                self._dev.setdefault(mac, []).append(vec)

    def _health_locked(self) -> str:
        if any(cat in ("ARP", "DNS", "DOS") for _, _, cat, _ in self._alerts):
            return "CONTAMINATED"
        if self._flagged:
            return "CAUTION"
        return "CLEAN"

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "collecting": self.collecting,
                "samples": len(self._net),
                "devices": len(self._dev),
                "started": self.started,
                "ended": self.ended,
                "flagged_windows": len(self._flagged),
                "alert_count": len(self._alerts),
                "health": self._health_locked(),
            }

    def feature_summary(self) -> list[dict[str, Any]]:
        """Per-feature statistics of what the baseline is currently learning."""
        with self._lock:
            if not self._net:
                return [
                    {
                        "name": name,
                        "label": FEATURE_METADATA[name][0],
                        "description": FEATURE_METADATA[name][1],
                        "mean": None,
                        "min": None,
                        "max": None,
                        "latest": None,
                    }
                    for name in FEATURE_NAMES
                ]
            arr = np.array(self._net, dtype=float).reshape(-1, len(FEATURE_NAMES))
            means = arr.mean(axis=0)
            mins = arr.min(axis=0)
            maxs = arr.max(axis=0)
            latest = arr[-1]
            return [
                {
                    "name": name,
                    "label": FEATURE_METADATA[name][0],
                    "description": FEATURE_METADATA[name][1],
                    "mean": float(means[i]),
                    "min": float(mins[i]),
                    "max": float(maxs[i]),
                    "latest": float(latest[i]),
                }
                for i, name in enumerate(FEATURE_NAMES)
            ]

    def device_summary(self, min_device_samples: int = 200) -> list[dict[str, Any]]:
        with self._lock:
            return [
                {"mac": mac, "windows": len(vecs), "ready": len(vecs) >= min_device_samples}
                for mac, vecs in sorted(self._dev.items(), key=lambda kv: -len(kv[1]))
            ]

    def live_warnings(self, min_samples: int = 120) -> list[dict[str, str]]:
        """Return live, plain-language warnings about baseline quality and contamination."""
        with self._lock:
            out: list[dict[str, str]] = []
            sec_alerts = [(ts, sev, cat, desc) for ts, sev, cat, desc in self._alerts
                          if cat in ("ARP", "DNS", "DOS")]
            if sec_alerts:
                cats = ", ".join(sorted({cat for _, _, cat, _ in sec_alerts}))
                out.append({
                    "level": "CRITICAL",
                    "title": f"Attack/suspicious traffic seen during baseline ({len(sec_alerts)} {cats} alert(s))",
                    "detail": (f"Latest: {sec_alerts[-1][3][:120]}. Training on attack traffic teaches the model "
                               "that attacks are normal. Keep 'Exclude flagged windows' enabled or discard & restart."),
                })
            if self._flagged:
                out.append({
                    "level": "WARN",
                    "title": f"{len(self._flagged)} of {len(self._net)} window(s) flagged as unusual/contaminated",
                    "detail": "Windows with high SYN/ARP spikes or overlapping rule alerts are flagged automatically.",
                })
            n = len(self._net)
            if n >= 20:
                arr = np.array(self._net, dtype=float).reshape(-1, len(FEATURE_NAMES))
                if np.all(arr.std(axis=0) == 0):
                    out.append({
                        "level": "CRITICAL",
                        "title": "No traffic variation yet",
                        "detail": "Every window looks identical. Browse or stream normally so the model learns real variety.",
                    })
                elif float(arr[:, 9].mean()) > 0.25:
                    out.append({
                        "level": "WARN",
                        "title": f"High average SYN share ({arr[:, 9].mean():.0%})",
                        "detail": "Many half-open TCP connections in baseline; check for port scans or failing apps.",
                    })
            if n < min_samples:
                out.append({
                    "level": "INFO",
                    "title": f"Collecting baseline ({n}/{min_samples} active windows)",
                    "detail": f"Need {min_samples - n} more 1-second windows with traffic before training.",
                })
            return out

    def network_array(self) -> np.ndarray:
        with self._lock:
            return np.array(self._net, dtype=float).reshape(-1, len(FEATURE_NAMES))

    def clean_network_array(self, exclude_flagged: bool = True) -> tuple[np.ndarray, int]:
        """Return (training_array, excluded_count)."""
        with self._lock:
            if not exclude_flagged or not self._flagged:
                return np.array(self._net, dtype=float).reshape(-1, len(FEATURE_NAMES)), 0
            kept = [v for i, v in enumerate(self._net) if i not in self._flagged]
            excluded = len(self._net) - len(kept)
            return np.array(kept, dtype=float).reshape(-1, len(FEATURE_NAMES)), excluded

    def device_arrays(self) -> dict[str, np.ndarray]:
        with self._lock:
            return {m: np.array(v, dtype=float).reshape(-1, len(DEVICE_FEATURE_NAMES))
                    for m, v in self._dev.items()}

    def quality_problems(self, min_samples: int, exclude_flagged: bool = False) -> list[str]:
        """Data-quality checks before training. Empty list = acceptable."""
        X, _ = self.clean_network_array(exclude_flagged=exclude_flagged)
        out: list[str] = []
        if len(X) < min_samples:
            out.append(f"Only {len(X)} traffic windows collected; at least {min_samples} are needed. "
                       "Keep monitoring during normal use for longer.")
            return out
        if not np.isfinite(X).all():
            out.append("Baseline contains invalid (non-finite) values.")
        if np.all(X.std(axis=0) == 0):
            out.append("Baseline shows no variation at all (identical windows); it is not representative.")
        return out

    def save(self, directory: Path, stamp: str) -> Path:
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"baseline_{stamp}.npz"
        arrays = {"net": self.network_array()}
        arrays.update({f"dev_{m.replace(':', '')}": a for m, a in self.device_arrays().items()})
        np.savez(path, **arrays)  # type: ignore[arg-type]
        return path
