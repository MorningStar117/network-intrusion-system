"""Detector interface. Detectors never block or change anything: they only emit events."""

from __future__ import annotations

from ..capture.packet_normalizer import PacketRecord
from ..core.config import Settings
from .event_models import DetectionEvent

VISIBILITY = ("Only traffic visible to this computer is analysed; attacks between other devices "
              "may not be observable in normal Wi-Fi mode.")


class Detector:
    name = "detector"

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def configure(self, settings: Settings) -> None:
        self.settings = settings

    def process(self, rec: PacketRecord) -> list[DetectionEvent]:
        raise NotImplementedError

    def tick(self, now: float) -> list[DetectionEvent]:
        return []
