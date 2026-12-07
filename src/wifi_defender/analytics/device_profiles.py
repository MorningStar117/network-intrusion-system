"""Per-device activity rolled up to one-minute rows (device_activity_windows)."""

from __future__ import annotations

import json
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from ..storage.database import Database, iso_from_epoch
from .feature_extraction import DeviceWindow


@dataclass
class _Minute:
    packets: int = 0
    bytes: int = 0
    pin: int = 0
    pout: int = 0
    bin: int = 0
    bout: int = 0
    dns: int = 0
    tcp: int = 0
    udp: int = 0
    peers: set[str] = field(default_factory=set)


class DeviceActivityStore:
    def __init__(self, db: Database, find_device: Callable[[str], str | None]) -> None:
        self.db, self.find_device = db, find_device
        self._buckets: dict[int, dict[str, _Minute]] = {}
        self._lock = threading.Lock()

    def add(self, sec: int, devs: dict[str, DeviceWindow]) -> None:
        minute = sec // 60 * 60
        with self._lock:
            old = [m for m in self._buckets if m < minute]
            bucket = self._buckets.setdefault(minute, {})
            for mac, w in devs.items():
                m = bucket.setdefault(mac, _Minute())
                m.packets += w.packets
                m.bytes += w.bytes
                m.pin += w.packets_in
                m.pout += w.packets_out
                m.bin += w.bytes_in
                m.bout += w.bytes_out
                m.dns += w.dns
                m.tcp += w.tcp
                m.udp += w.udp
                m.peers |= w.peers
            flushing = {m: self._buckets.pop(m) for m in old}
        self._write(flushing)

    def flush_all(self) -> None:
        with self._lock:
            flushing, self._buckets = self._buckets, {}
        self._write(flushing)

    def _write(self, buckets: dict[int, dict[str, _Minute]]) -> None:
        for minute, macs in buckets.items():
            for mac, m in macs.items():
                did = self.find_device(mac)
                if not did:
                    continue
                shares = {"dns": m.dns / m.packets, "tcp": m.tcp / m.packets, "udp": m.udp / m.packets}
                self.db.execute(
                    "INSERT INTO device_activity_windows(device_id, window_start, window_seconds, data_source, "
                    "packet_count, byte_count, packets_in, packets_out, bytes_in, bytes_out, "
                    "protocol_shares_json, distinct_endpoints) VALUES (?,?,?,?,?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(device_id, window_start, data_source) DO UPDATE SET "
                    "packet_count=packet_count+excluded.packet_count, byte_count=byte_count+excluded.byte_count, "
                    "packets_in=packets_in+excluded.packets_in, packets_out=packets_out+excluded.packets_out, "
                    "bytes_in=bytes_in+excluded.bytes_in, bytes_out=bytes_out+excluded.bytes_out",
                    (did, iso_from_epoch(minute), 60, "PACKET", m.packets, m.bytes, m.pin, m.pout, m.bin,
                     m.bout, json.dumps(shares), len(m.peers)))

    def series(self, device_id: str, since_iso: str) -> list[dict[str, Any]]:
        return [dict(r) for r in self.db.query(
            "SELECT window_start, packet_count, byte_count, packets_in, packets_out, bytes_in, bytes_out, "
            "distinct_endpoints, protocol_shares_json FROM device_activity_windows WHERE device_id=? "
            "AND window_start>=? ORDER BY window_start", (device_id, since_iso))]
