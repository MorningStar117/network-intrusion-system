"""Typed models shared by every connector (plan 10.2/10.3)."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum

from ..core.exceptions import WifiDefenderError


class Capability(StrEnum):
    CLIENT_INVENTORY = "CLIENT_INVENTORY"
    CLIENT_TELEMETRY = "CLIENT_TELEMETRY"
    DISCONNECT = "DISCONNECT"
    BLOCK = "BLOCK"
    UNBLOCK = "UNBLOCK"


class ActionType(StrEnum):
    DISCONNECT = "DISCONNECT"
    BLOCK = "BLOCK"
    UNBLOCK = "UNBLOCK"


class ActionStatus(StrEnum):
    REQUESTED = "REQUESTED"
    IN_PROGRESS = "IN_PROGRESS"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class ControllerClient:
    client_id: str
    mac: str | None
    ip: str | None = None
    hostname: str | None = None
    connected: bool = True
    ssid: str | None = None


@dataclass(frozen=True)
class ClientTelemetry:
    client_id: str
    rx_bytes: int | None = None
    tx_bytes: int | None = None


@dataclass
class ActionResult:
    status: ActionStatus
    details: str = ""
    action_ref: str | None = None            # controller-side id used to verify later
    confirmed_blocked: bool | None = None    # True ONLY when the controller reports the restriction active


@dataclass(frozen=True)
class ConnectionStatus:
    ok: bool
    message: str
    capabilities: frozenset[Capability] = field(default_factory=frozenset)


class ConnectorError(WifiDefenderError):
    """Controller refused or failed the request (outcome known: it did not happen)."""


class ConnectorTimeout(ConnectorError):
    """No answer: the request MAY have been applied. Outcome must be reported as UNKNOWN."""


class UnsupportedOperation(ConnectorError):
    pass
