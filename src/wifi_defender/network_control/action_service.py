"""Audited access-control actions (SRS 4.8). 'Blocked' only ever follows controller CONFIRMATION.

Safeguards enforced here: explicit confirmation, capability check, target mapping, immutable request record,
append-only status log, verification, honest FAILED/UNKNOWN states, and no local trust decision ever
sets enforcement. Forged deauthentication / ARP poisoning is not implemented anywhere.
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from ..core.exceptions import WifiDefenderError
from ..discovery.inventory_service import InventoryService
from ..storage.database import Database, iso_from_epoch
from .adapters.manual import instructions
from .base import RouterConnector
from .capability_models import (
    ActionResult,
    ActionStatus,
    ActionType,
    Capability,
    ConnectorError,
    ConnectorTimeout,
)

log = logging.getLogger(__name__)
NEEDS = {ActionType.DISCONNECT: Capability.DISCONNECT, ActionType.BLOCK: Capability.BLOCK,
         ActionType.UNBLOCK: Capability.UNBLOCK}


class ActionRefused(WifiDefenderError):
    """The request was not sent to any controller (nothing was changed)."""


@dataclass
class ActionOutcome:
    action_id: str
    status: ActionStatus
    details: str


class ActionService:
    def __init__(self, db: Database, inventory: InventoryService,
                 connector_provider: Callable[[], RouterConnector | None],
                 controller_id_provider: Callable[[], str | None],
                 clock: Callable[[], float] = time.time) -> None:
        self.db, self.inv, self._conn, self._cid, self.clock = db, inventory, connector_provider, controller_id_provider, clock

    def _log(self, action_id: str, status: ActionStatus, details: str = "") -> None:
        self.db.execute("INSERT INTO network_action_status_log(action_id, status, recorded_at, details) VALUES (?,?,?,?)",
                        (action_id, status.value, iso_from_epoch(self.clock()), details or None))

    def _set_enforcement(self, device_id: str, value: str) -> None:
        self.db.execute("UPDATE devices SET enforcement_status=? WHERE device_id=?", (value, device_id))

    def evidence(self, device: dict[str, Any]) -> dict[str, Any]:
        return {"device_id": device["device_id"], "name": device.get("display_name"), "mac": device.get("current_mac"),
                "ip": device.get("current_ip"), "hostname": device.get("current_hostname"),
                "identity_confidence": device.get("identity_confidence"),
                "trust_status": device.get("trust_status"), "controller_client_id": device.get("controller_client_id"),
                "last_source": device.get("last_source")}

    def _client_id(self, device: dict[str, Any], connector: RouterConnector) -> str:
        if device.get("controller_client_id"):
            return str(device["controller_client_id"])
        if Capability.CLIENT_INVENTORY in connector.get_capabilities() and device.get("current_mac"):
            for c in connector.get_clients():
                if c.mac and c.mac.lower() == device["current_mac"]:
                    return c.client_id
        raise ActionRefused("This device is not in the router/controller's client list, so it cannot be targeted. "
                            "Use the Manual Block Assistant instead.")

    def request(self, device_id: str, action: ActionType, actor: str, confirmed: bool) -> ActionOutcome:
        if not confirmed:
            raise ActionRefused("Explicit confirmation is required.")
        if not actor.strip():
            raise ActionRefused("An administrator name is required.")
        connector = self._conn()
        if connector is None:
            raise ActionRefused("No router/controller connector is configured. Router control is unavailable; "
                                "use the Manual Block Assistant.")
        device = self.inv.get_device(device_id)
        if device is None:
            raise ActionRefused("Unknown device.")
        if device.get("is_self"):
            raise ActionRefused("This is the computer running Wi-Fi Defender; it cannot be blocked from here.")
        if NEEDS[action] not in connector.get_capabilities():
            raise ActionRefused(f"This router/controller does not support '{action.value}'. Nothing was done.")
        try:
            client_id = self._client_id(device, connector)
        except ConnectorError as exc:
            raise ActionRefused(f"Could not look the device up on the controller: {exc}") from exc

        action_id = str(uuid.uuid4())
        ev = {**self.evidence(device), "client_id": client_id, "connector": connector.name, "mock": connector.is_mock}
        with self.db.transaction() as conn:
            conn.execute("INSERT INTO network_actions(action_id, device_id, controller_id, action, requested_by, requested_at, "
                         "identity_evidence_json) VALUES (?,?,?,?,?,?,?)",
                         (action_id, device_id, self._cid(), action.value, actor.strip(),
                          iso_from_epoch(self.clock()), json.dumps(ev, default=str)))
            conn.execute("INSERT INTO network_action_status_log(action_id, status, recorded_at, details) VALUES (?,?,?,?)",
                         (action_id, ActionStatus.REQUESTED.value, iso_from_epoch(self.clock()), None))
        if action is ActionType.BLOCK:
            self._set_enforcement(device_id, "REQUESTED")
        try:
            self._log(action_id, ActionStatus.IN_PROGRESS, "request sent to controller")
            call = {ActionType.DISCONNECT: connector.disconnect_client, ActionType.BLOCK: connector.block_client,
                    ActionType.UNBLOCK: connector.unblock_client}[action]
            result: ActionResult = call(client_id)
            result = self._verify(connector, action, result)
        except ConnectorTimeout as exc:
            result = ActionResult(ActionStatus.UNKNOWN, f"no answer from controller: {exc}")
        except ConnectorError as exc:
            result = ActionResult(ActionStatus.FAILED, str(exc))
        except Exception as exc:                      # never let an unexpected error look like success
            log.exception("controller action crashed")
            result = ActionResult(ActionStatus.UNKNOWN, f"unexpected error: {exc}")
        self._log(action_id, result.status, result.details)
        self._apply_enforcement(device_id, action, result)
        return ActionOutcome(action_id, result.status, result.details)

    @staticmethod
    def _verify(connector: RouterConnector, action: ActionType, result: ActionResult) -> ActionResult:
        """Trust only what the controller CONFIRMS. A block is 'succeeded' only if it reports the restriction active."""
        if action is ActionType.DISCONNECT:
            return result
        want_blocked = action is ActionType.BLOCK
        if result.confirmed_blocked is None and result.action_ref:
            try:
                result = connector.get_action_status(result.action_ref)
            except ConnectorError:
                return ActionResult(ActionStatus.UNKNOWN, "controller state could not be verified", result.action_ref)
        if result.status is ActionStatus.SUCCEEDED and result.confirmed_blocked is want_blocked:
            return result
        if result.status in (ActionStatus.FAILED,):
            return result
        return ActionResult(ActionStatus.UNKNOWN, "the controller did not confirm the restriction state "
                            f"({result.details})", result.action_ref)

    def _apply_enforcement(self, device_id: str, action: ActionType, result: ActionResult) -> None:
        if action is ActionType.DISCONNECT:
            return
        if action is ActionType.BLOCK:
            self._set_enforcement(device_id, {ActionStatus.SUCCEEDED: "BLOCKED", ActionStatus.FAILED: "FAILED"}
                                  .get(result.status, "UNKNOWN"))
        elif result.status is ActionStatus.SUCCEEDED:
            self._set_enforcement(device_id, "NONE")
        elif result.status is ActionStatus.UNKNOWN:
            self._set_enforcement(device_id, "UNKNOWN")        # UNBLOCK failed: previous state stands

    # ---- Tier 3: manual assistant -------------------------------------
    def manual_instructions(self, device_id: str) -> str:
        d = self.inv.get_device(device_id)
        if d is None:
            raise ActionRefused("Unknown device.")
        return instructions(d)

    def record_manual_block(self, device_id: str, actor: str, note: str = "") -> str:
        """The administrator says they blocked the device on the router themselves. Recorded as UNVERIFIED;
        enforcement is UNKNOWN, never BLOCKED."""
        if not actor.strip():
            raise ActionRefused("An administrator name is required.")
        d = self.inv.get_device(device_id)
        if d is None:
            raise ActionRefused("Unknown device.")
        action_id = str(uuid.uuid4())
        with self.db.transaction() as conn:
            conn.execute("INSERT INTO network_actions(action_id, device_id, controller_id, action, requested_by, requested_at, "
                         "identity_evidence_json) VALUES (?,?,?,?,?,?,?)",
                         (action_id, device_id, None, "BLOCK", actor.strip(), iso_from_epoch(self.clock()),
                          json.dumps({**self.evidence(d), "manual": True}, default=str)))
            conn.execute("INSERT INTO network_action_status_log(action_id, status, recorded_at, details) VALUES (?,?,?,?)",
                         (action_id, ActionStatus.UNKNOWN.value, iso_from_epoch(self.clock()),
                          "Manual block reported by the administrator; NOT verified by any controller. " + note.strip()))
            conn.execute("UPDATE devices SET enforcement_status='UNKNOWN' WHERE device_id=?", (device_id,))
        return action_id

    def history(self, device_id: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        sql = ("SELECT a.action_id, a.device_id, COALESCE(d.display_name, d.current_mac) AS device, a.action, a.requested_by, "
               "a.requested_at, a.controller_id, (SELECT status FROM network_action_status_log l WHERE l.action_id=a.action_id "
               "ORDER BY log_id DESC LIMIT 1) AS status, (SELECT details FROM network_action_status_log l WHERE "
               "l.action_id=a.action_id ORDER BY log_id DESC LIMIT 1) AS details FROM network_actions a "
               "LEFT JOIN devices d ON d.device_id=a.device_id")
        params: tuple[Any, ...] = ()
        if device_id:
            sql += " WHERE a.device_id=?"
            params = (device_id,)
        sql += " ORDER BY a.requested_at DESC LIMIT ?"
        return [dict(r) for r in self.db.query(sql, (*params, limit))]
