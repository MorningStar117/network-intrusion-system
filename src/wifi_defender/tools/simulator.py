"""Real-time synthetic traffic source for DEMO mode. Implements the PacketSource protocol.

Feeds PacketRecords straight into the capture service (use normalizer=identity). It does not open a
network interface or send anything. Attacks are injected on a repeating cycle so demos are repeatable.
"""

from __future__ import annotations

import random
import threading
import time
from collections.abc import Callable
from typing import Any

from .scenarios import arp_spoof, dns_spoof, icmp_flood, normal_second, syn_flood, udp_flood

CYCLE = [("arp", arp_spoof), ("dns", dns_spoof), ("syn", syn_flood), ("icmp", icmp_flood), ("udp", udp_flood)]


class SimulatedSource:
    def __init__(self, attacks: bool = True, first_attack_after: float = 40.0, attack_every: float = 25.0,
                 seed: int = 7) -> None:
        self.attacks, self.first, self.every = attacks, first_attack_after, attack_every
        self._rng = random.Random(seed)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self, on_packet: Callable[[Any], None]) -> None:
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, args=(on_packet,), daemon=True, name="simulator")
        self._thread.start()

    def _run(self, on_packet: Callable[[Any], None]) -> None:
        t0 = time.time()
        nxt, k, txid = t0 + self.first, 0, 0
        while not self._stop.is_set():
            now = time.time()
            txid = (txid + 1) % 65535
            for r in normal_second(now, self._rng, txid):
                on_packet(r)
            if self.attacks and now >= nxt:
                for r in CYCLE[k % len(CYCLE)][1](now):
                    on_packet(r)
                k, nxt = k + 1, now + self.every
            self._stop.wait(1.0)

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3)

    def is_alive(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def error(self) -> str | None:
        return None
