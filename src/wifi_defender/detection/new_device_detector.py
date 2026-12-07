"""New/unknown device alert (SRS FR-047). Unknown is NOT labelled malicious."""

from __future__ import annotations

from typing import Any

from .event_models import DetectionEvent, Severity

SOURCE_TEXT = {
    "CONTROLLER": "reported by the router/controller",
    "ARP_SWEEP": "found by an active network scan from this computer",
    "ARP": "observed in ARP traffic by this computer",
    "PACKET": "observed in network traffic by this computer",
    "DHCP": "observed requesting an address (DHCP) by this computer",
}


def new_device_event(device: dict[str, Any], source: str, ts: float) -> DetectionEvent:
    via = SOURCE_TEXT.get(source, source)
    controller = source == "CONTROLLER"
    name = device.get("display_name") or device.get("current_hostname") or "unnamed device"
    return DetectionEvent(
        "NEW_DEVICE", "DEV-001", "RULE", Severity.INFORMATIONAL,
        f"New device not yet approved: {name} (MAC {device.get('current_mac') or 'unknown'}, "
        f"IP {device.get('current_ip') or 'unknown'}), {via}. Unknown does not mean malicious - "
        "review it and approve or reject it.",
        ts, f"newdev:{device['device_id']}", source=device.get("current_mac"),
        source_mac=device.get("current_mac"), source_ip=device.get("current_ip"),
        device_id=device["device_id"],
        evidence={"device_id": device["device_id"], "discovery_source": source,
                  "mac": device.get("current_mac"), "ip": device.get("current_ip"),
                  "hostname": device.get("current_hostname"),
                  "authoritative": controller},
        recommended_step="Open the device, check it is yours, then Approve or mark Untrusted.",
        limitations=("Seen by this computer only; not a confirmed list of everything on the "
                     "network." if not controller else "Based on the router/controller's client list."))
