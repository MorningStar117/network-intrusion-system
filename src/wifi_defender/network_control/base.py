"""Vendor-neutral connector interface. Vendor code lives only in network_control/adapters/."""

from __future__ import annotations

from abc import ABC, abstractmethod

from .capability_models import (
    ActionResult,
    Capability,
    ClientTelemetry,
    ConnectionStatus,
    ControllerClient,
    UnsupportedOperation,
)


class RouterConnector(ABC):
    name: str = "connector"
    vendor: str = "unknown"
    model: str = ""
    is_mock: bool = False

    @abstractmethod
    def test_connection(self) -> ConnectionStatus: ...

    @abstractmethod
    def get_capabilities(self) -> frozenset[Capability]: ...

    def get_clients(self) -> list[ControllerClient]:
        raise UnsupportedOperation("client inventory is not supported by this connector")

    def get_client_telemetry(self, client_id: str) -> ClientTelemetry:
        raise UnsupportedOperation("client telemetry is not supported by this connector")

    def disconnect_client(self, client_id: str) -> ActionResult:
        raise UnsupportedOperation("disconnect is not supported by this connector")

    def block_client(self, client_id: str) -> ActionResult:
        raise UnsupportedOperation("block is not supported by this connector")

    def unblock_client(self, client_id: str) -> ActionResult:
        raise UnsupportedOperation("unblock is not supported by this connector")

    def get_action_status(self, action_ref: str) -> ActionResult:
        raise UnsupportedOperation("action status is not supported by this connector")

    def close(self) -> None:
        return None
