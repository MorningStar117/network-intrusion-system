"""Common event structure emitted by every detector (plan 7.6)."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    INFORMATIONAL = "INFORMATIONAL"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)


@dataclass
class DetectionEvent:
    category: str            # ARP | DNS | DOS | NEW_DEVICE | ANOMALY | SYSTEM
    rule_id: str
    method: str              # RULE | ML | SYSTEM
    severity: Severity
    description: str         # plain language; heuristic findings are never stated as proven attacks
    ts: float                # event time, seconds since epoch (UTC)
    dedup_key: str
    source: str | None = None
    target: str | None = None
    source_mac: str | None = None      # hints used to link the event to a device record
    source_ip: str | None = None
    device_id: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)   # metadata only, never payloads
    recommended_step: str = ""
    limitations: str = ""
    score: float | None = None          # meaning is documented per detector (rule: observed/threshold)
