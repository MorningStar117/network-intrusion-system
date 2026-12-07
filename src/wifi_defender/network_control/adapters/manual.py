"""Manual Block Assistant text (Tier 3, works with ANY router). It controls nothing by itself."""

from __future__ import annotations

from typing import Any


def instructions(device: dict[str, Any]) -> str:
    mac = device.get("current_mac") or "unknown"
    ip = device.get("current_ip") or "unknown"
    name = device.get("display_name") or device.get("current_hostname") or "unnamed device"
    return (
        f"Device: {name}\nMAC address: {mac}\nLast IP address: {ip}\n\n"
        "To block this device on ANY router:\n"
        "1. Open the router's admin page (often the gateway address printed on its label, e.g. 192.168.x.1).\n"
        "2. Find 'MAC filtering', 'Access control', 'Parental controls' or 'Blocked devices'\n"
        "   (the name differs between routers).\n"
        "3. Add the MAC address above to the block list (or remove it from the allow list), then save.\n"
        "4. Many routers need the device to reconnect before the rule applies.\n\n"
        "Limits you should know: a device with a randomised/private Wi-Fi address can bypass a MAC block by "
        "changing its address, and MAC addresses can be copied. Changing the Wi-Fi password is the "
        "stronger way to remove an unwanted device.\n\n"
        "Wi-Fi Defender cannot see whether the router accepted the rule. After you apply it, use 'I applied "
        "this block manually' so the action is recorded, marked UNVERIFIED (never shown as Blocked)."
    )
