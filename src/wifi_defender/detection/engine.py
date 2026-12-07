"""Runs the rule detectors over normalised packets. A failing detector never stops the others."""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass, field

from ..capture.packet_normalizer import PacketRecord
from ..core.config import Settings
from .arp_detector import ArpDetector
from .base import Detector
from .dns_detector import DnsDetector
from .dos_detector import DosDetector
from .event_models import DetectionEvent

log = logging.getLogger(__name__)


@dataclass
class DetectorDiagnostics:
    packets: int = 0
    events: int = 0
    errors: int = 0
    per_detector_events: dict[str, int] = field(default_factory=dict)
    per_detector_errors: dict[str, int] = field(default_factory=dict)


class DetectionEngine:
    def __init__(self, settings: Settings,
                 sink: Callable[[DetectionEvent], object] | None = None) -> None:
        self.detectors: list[Detector] = [ArpDetector(settings), DnsDetector(settings),
                                          DosDetector(settings)]
        self.sink = sink
        self.diagnostics = DetectorDiagnostics()

    def configure(self, settings: Settings) -> None:
        for d in self.detectors:
            d.configure(settings)

    def _emit(self, events: list[DetectionEvent], name: str) -> list[DetectionEvent]:
        for e in events:
            self.diagnostics.events += 1
            self.diagnostics.per_detector_events[name] = \
                self.diagnostics.per_detector_events.get(name, 0) + 1
            if self.sink is not None:
                try:
                    self.sink(e)
                except Exception:
                    log.exception("event sink failed")
        return events

    def process(self, rec: PacketRecord) -> list[DetectionEvent]:
        self.diagnostics.packets += 1
        out: list[DetectionEvent] = []
        for d in self.detectors:
            try:
                out += self._emit(d.process(rec), d.name)
            except Exception:
                self.diagnostics.errors += 1
                self.diagnostics.per_detector_errors[d.name] = \
                    self.diagnostics.per_detector_errors.get(d.name, 0) + 1
                log.exception("detector %s failed", d.name)
        return out

    def tick(self, now: float) -> list[DetectionEvent]:
        out: list[DetectionEvent] = []
        for d in self.detectors:
            try:
                out += self._emit(d.tick(now), d.name)
            except Exception:
                self.diagnostics.errors += 1
                log.exception("detector %s tick failed", d.name)
        return out
