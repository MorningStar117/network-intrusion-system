"""MOCK connector. FOR TESTING AND DEMOS ONLY - it controls nothing real.

It exists so the whole access-control workflow (confirmation, audit, verification, failure handling)
can be exercised without hardware. The UI labels it MOCK everywhere. Never present it as real support.
"""

from __future__ import annotations

import itertools

from ..base import RouterConnector
from ..capability_models import (
    ActionResult,
    ActionStatus,
    Capability,
    ClientTelemetry,
    ConnectionStatus,
    ConnectorError,
    ConnectorTimeout,
    ControllerClient,
)

ALL = frozenset(Capability)


class MockConnector(RouterConnector):
    name = "MOCK (testing only - controls nothing real)"
    vendor = "MOCK"
    model = "simulated"
    is_mock = True

    def __init__(self, clients: list[ControllerClient] | None = None,
                 capabilities: frozenset[Capability] = ALL, mode: str = "confirm") -> None:
        """mode: confirm | unverified (controller never confirms) | fail | timeout | offline"""
        self.clients = list(clients or [])
        self.caps, self.mode = capabilities, mode
        self.blocked: set[str] = set()
        self.disconnected: list[str] = []
        self._ids = itertools.count(1)
        self._refs: dict[str, tuple[str, str]] = {}

    def test_connection(self) -> ConnectionStatus:
        if self.mode == "offline":
            return ConnectionStatus(False, "MOCK controller is offline")
        return ConnectionStatus(True, "MOCK controller reachable (simulated)", self.caps)

    def get_capabilities(self) -> frozenset[Capability]:
        return self.caps

    def _guard(self) -> None:
        if self.mode == "offline":
            raise ConnectorError("MOCK controller is offline")

    def get_clients(self) -> list[ControllerClient]:
        self._guard()
        return list(self.clients)

    def get_client_telemetry(self, client_id: str) -> ClientTelemetry:
        self._guard()
        return ClientTelemetry(client_id, 1000, 2000)

    def _begin(self, kind: str, client_id: str) -> str:
        self._guard()
        if self.mode == "timeout":
            raise ConnectorTimeout("MOCK controller did not answer in time")
        if self.mode == "fail":
            raise ConnectorError("MOCK controller rejected the request")
        ref = f"mock-{next(self._ids)}"
        self._refs[ref] = (kind, client_id)
        return ref

    def disconnect_client(self, client_id: str) -> ActionResult:
        ref = self._begin("DISCONNECT", client_id)
        self.disconnected.append(client_id)
        return ActionResult(ActionStatus.SUCCEEDED, "MOCK disconnect applied", ref)

    def block_client(self, client_id: str) -> ActionResult:
        ref = self._begin("BLOCK", client_id)
        if self.mode == "unverified":
            return ActionResult(ActionStatus.IN_PROGRESS, "MOCK accepted; not yet confirmed", ref, None)
        self.blocked.add(client_id)
        return ActionResult(ActionStatus.SUCCEEDED, "MOCK block applied", ref, True)

    def unblock_client(self, client_id: str) -> ActionResult:
        ref = self._begin("UNBLOCK", client_id)
        if self.mode == "unverified":
            return ActionResult(ActionStatus.IN_PROGRESS, "MOCK accepted; not yet confirmed", ref, None)
        self.blocked.discard(client_id)
        return ActionResult(ActionStatus.SUCCEEDED, "MOCK unblock applied", ref, False)

    def get_action_status(self, action_ref: str) -> ActionResult:
        self._guard()
        kind, cid = self._refs.get(action_ref, ("", ""))
        if self.mode == "unverified" or not kind:
            return ActionResult(ActionStatus.UNKNOWN, "controller state cannot be verified", action_ref, None)
        return ActionResult(ActionStatus.SUCCEEDED, "verified", action_ref, cid in self.blocked)
