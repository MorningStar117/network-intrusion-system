"""Holds the active connector (if any) and syncs its client list into the inventory (Tier 2)."""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass

from ..core.config import Settings
from ..discovery.inventory_service import InventoryService
from ..storage.database import Database, iso_from_epoch
from .base import RouterConnector
from .capability_models import Capability, ConnectorError

log = logging.getLogger(__name__)


@dataclass
class ControllerStatus:
    configured: bool
    name: str
    is_mock: bool
    reachable: bool | None
    message: str
    capabilities: frozenset[Capability]
    last_sync: float | None
    last_error: str | None


class ControllerManager:
    def __init__(self, db: Database, inventory: InventoryService,
                 mock_factory: object | None = None) -> None:
        self.db, self.inv = db, inventory
        self.connector: RouterConnector | None = None
        self.controller_id: str | None = None
        self.last_sync: float | None = None
        self.last_error: str | None = None
        self.last_message = "No router connector configured"
        self._reachable: bool | None = None
        self._lock = threading.Lock()
        self._mock_factory = mock_factory

    def configure(self, settings: Settings) -> None:
        with self._lock:
            if self.connector is not None:
                try:
                    self.connector.close()
                except Exception:
                    log.exception("closing connector failed")
            self.connector, self.controller_id = None, None
            self.last_error, self._reachable = None, None
            if settings.connector == "mock":
                from .adapters.mock import MockConnector
                self.connector = MockConnector() if self._mock_factory is None else self._mock_factory()  # type: ignore[operator]
                self.controller_id = "mock"
                self.db.execute("INSERT OR IGNORE INTO router_integrations(controller_id, vendor, model, status, created_at) "
                                "VALUES ('mock','MOCK','simulated','CONFIGURED',?)", (iso_from_epoch(time.time()),))
                self.last_message = "MOCK connector (testing only)"
            else:
                self.last_message = "No router connector configured (router-dependent features unavailable)"

    def status(self) -> ControllerStatus:
        c = self.connector
        return ControllerStatus(c is not None, c.name if c else "none", bool(c and c.is_mock), self._reachable,
                                self.last_message, c.get_capabilities() if c else frozenset(), self.last_sync,
                                self.last_error)

    def test(self) -> ControllerStatus:
        if self.connector is not None:
            try:
                s = self.connector.test_connection()
                self._reachable, self.last_message = s.ok, s.message
                self.last_error = None if s.ok else s.message
            except Exception as exc:
                self._reachable, self.last_error, self.last_message = False, str(exc), str(exc)
        return self.status()

    def sync(self) -> int:
        """Pull the client list into the inventory. Returns number of clients (0 if unavailable)."""
        c = self.connector
        if c is None or Capability.CLIENT_INVENTORY not in c.get_capabilities():
            return 0
        try:
            clients = c.get_clients()
        except ConnectorError as exc:
            self.last_error, self._reachable = str(exc), False
            return 0
        except Exception as exc:
            log.exception("controller sync failed")
            self.last_error, self._reachable = str(exc), False
            return 0
        self._reachable, self.last_error, self.last_sync = True, None, time.time()
        seen = set()
        for cl in clients:
            r = self.inv.observe("CONTROLLER", mac=cl.mac, ip=cl.ip, hostname=cl.hostname,
                                 controller_id=cl.client_id, connected=cl.connected)
            if r:
                seen.add(r[0])
        # controller-authoritative devices that vanished from its list are no longer connected
        for row in self.db.query("SELECT device_id FROM devices WHERE presence_state='CONNECTED' AND last_source='CONTROLLER'"):
            if row["device_id"] not in seen:
                self.db.execute("UPDATE devices SET presence_state='OFFLINE' WHERE device_id=?", (row["device_id"],))
        return len(clients)
