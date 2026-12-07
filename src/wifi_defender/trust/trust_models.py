"""Trust (administrative) and enforcement (network) are separate concepts (plan 3.3)."""

from __future__ import annotations

from enum import StrEnum


class TrustStatus(StrEnum):
    UNKNOWN = "UNKNOWN"
    TRUSTED = "TRUSTED"
    UNTRUSTED = "UNTRUSTED"


class EnforcementStatus(StrEnum):
    NONE = "NONE"
    REQUESTED = "REQUESTED"
    IN_PROGRESS = "IN_PROGRESS"
    BLOCKED = "BLOCKED"          # only after the controller confirms the restriction is active
    FAILED = "FAILED"
    UNKNOWN = "UNKNOWN"
