"""Capture lifecycle with a bounded queue (plan 5.3).

Hot path: the capture callback ONLY counts and enqueues. Parsing, sinks and database writes happen
on a worker thread. If the queue is full the packet is dropped and counted - memory never grows
without bound. A dead capture thread is reported as FAILED, never as a healthy zero-traffic state.
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol

from ..storage.database import Database, utc_now
from ..storage.repositories import end_capture_session, start_capture_session
from .adapter_manager import CaptureError
from .packet_normalizer import PacketRecord, normalize_packet

log = logging.getLogger(__name__)


class CaptureState(Enum):
    STOPPED = "STOPPED"
    STARTING = "STARTING"
    RUNNING = "RUNNING"
    STOPPING = "STOPPING"
    FAILED = "FAILED"


class PacketSource(Protocol):
    def start(self, on_packet: Callable[[Any], None]) -> None: ...
    def stop(self) -> None: ...
    def is_alive(self) -> bool: ...
    def error(self) -> str | None: ...


class ScapySource:
    """Live capture via Scapy/Npcap (needs Npcap on Windows; not verified in the Linux sandbox)."""

    # Scapy sets `running` BEFORE it opens the adapter, so "running" alone does not prove the
    # capture works. We require it to stay error-free for SETTLE seconds before reporting success.
    SETTLE = 0.4

    def __init__(self, iface: str, bpf: str = "", startup_timeout: float = 3.0) -> None:
        self.iface, self.bpf, self.startup_timeout = iface, bpf, startup_timeout
        self._sniffer: Any = None
        self._last_error: str | None = None

    def start(self, on_packet: Callable[[Any], None]) -> None:
        from scapy.all import AsyncSniffer
        self._sniffer = AsyncSniffer(iface=self.iface or None, prn=on_packet, store=False,
                                     filter=self.bpf or None)
        self._sniffer.start()
        deadline = time.monotonic() + self.startup_timeout
        running_since: float | None = None
        while time.monotonic() < deadline:
            if self._sniffer.exception is not None:
                self._fail_start()
            if not self._sniffer.thread.is_alive() and not self._sniffer.running:
                self._fail_start()
            if self._sniffer.running:
                running_since = running_since or time.monotonic()
                if time.monotonic() - running_since >= self.SETTLE:
                    return
            time.sleep(0.05)
        self._last_error = "capture did not start within the timeout"
        self._discard()
        raise CaptureError("capture did not start within the timeout "
                           "(check Npcap, the selected adapter and privileges)")

    def _fail_start(self) -> None:
        err = self._sniffer.exception
        self._last_error = str(err) if err is not None else "capture thread exited"
        self._discard()
        raise CaptureError(f"capture failed to start: {self._last_error}")

    def _discard(self) -> None:
        sniffer, self._sniffer = self._sniffer, None
        try:
            if sniffer is not None and sniffer.running:
                sniffer.stop()
        except Exception:
            pass          # the failure is already recorded in _last_error

    def stop(self) -> None:
        sniffer, self._sniffer = self._sniffer, None
        if sniffer is None:
            return
        if sniffer.exception is not None:
            self._last_error = str(sniffer.exception)
        try:
            if sniffer.running:
                sniffer.stop()
        except Exception as exc:         # Scapy re-raises a captured thread error on stop()
            self._last_error = self._last_error or str(exc)

    def is_alive(self) -> bool:
        s = self._sniffer
        return bool(s is not None and s.running and s.exception is None and s.thread.is_alive())

    def error(self) -> str | None:
        s = self._sniffer
        if s is not None and s.exception is not None:
            return str(s.exception)
        return self._last_error


@dataclass(frozen=True)
class CaptureStats:
    state: CaptureState
    iface: str
    captured: int        # packets handed to us by the capture engine
    processed: int       # packets normalised and delivered to sinks
    dropped: int         # packets discarded because the queue was full
    unsupported: int     # not ARP/IPv4 (e.g. IPv6): counted, not analysed
    errors: int          # normalisation failures
    sink_errors: int     # consumer exceptions (never allowed to stop capture)
    queue_depth: int
    queue_capacity: int
    started_at: str | None
    error: str | None


class CaptureService:
    def __init__(self, source_factory: Callable[[str, str], PacketSource] | None = None,
                 queue_size: int = 10_000,
                 normalizer: Callable[[Any], PacketRecord | None] = normalize_packet,
                 db: Database | None = None) -> None:
        self._source_factory = source_factory or (lambda iface, bpf: ScapySource(iface, bpf))
        self._normalizer = normalizer
        self._db = db
        self._queue: queue.Queue[Any] = queue.Queue(maxsize=queue_size)
        self._sinks: list[Callable[[PacketRecord], None]] = []
        self._lock = threading.RLock()
        self._state = CaptureState.STOPPED
        self._iface = ""
        self._error: str | None = None
        self._started_at: str | None = None
        self._session_id: int | None = None
        self._source: PacketSource | None = None
        self._worker: threading.Thread | None = None
        self._stop_worker = threading.Event()
        self._accepting = False
        # single-writer counters: captured/dropped by the capture thread, the rest by the worker
        self._captured = self._processed = self._dropped = 0
        self._unsupported = self._errors = self._sink_errors = 0

    # ---- consumers -----------------------------------------------------
    def add_sink(self, sink: Callable[[PacketRecord], None]) -> None:
        self._sinks.append(sink)

    # ---- hot path ------------------------------------------------------
    def _on_packet(self, pkt: Any) -> None:
        if not self._accepting:
            return
        self._captured += 1
        try:
            self._queue.put_nowait(pkt)
        except queue.Full:
            self._dropped += 1

    # ---- worker --------------------------------------------------------
    def _run_worker(self) -> None:
        while True:
            try:
                pkt = self._queue.get(timeout=0.1)
            except queue.Empty:
                if self._stop_worker.is_set():
                    return
                continue
            try:
                record = self._normalizer(pkt)
            except Exception:
                self._errors += 1
                continue
            if record is None:
                self._unsupported += 1
                continue
            for sink in list(self._sinks):
                try:
                    sink(record)
                except Exception:
                    self._sink_errors += 1
                    log.exception("packet sink failed")
            self._processed += 1

    # ---- lifecycle -----------------------------------------------------
    def start(self, iface: str, bpf: str = "") -> None:
        """Start capturing. Idempotent while running. Raises CaptureError (state -> FAILED)."""
        with self._lock:
            if self._state in (CaptureState.RUNNING, CaptureState.STARTING):
                return
            self._reset()
            self._state, self._iface = CaptureState.STARTING, iface
            self._stop_worker.clear()
            self._worker = threading.Thread(target=self._run_worker, name="capture-worker",
                                            daemon=True)
            self._worker.start()
            try:
                self._source = self._source_factory(iface, bpf)
                self._accepting = True
                self._source.start(self._on_packet)
            except Exception as exc:
                self._accepting = False
                self._shutdown_worker()
                self._state, self._error = CaptureState.FAILED, str(exc)
                log.error("capture failed to start on %s: %s", iface, exc)
                if isinstance(exc, CaptureError):
                    raise
                raise CaptureError(f"capture failed to start: {exc}") from exc
            self._started_at = utc_now()
            self._state = CaptureState.RUNNING
            self._open_session()
            log.info("capture started on %s", iface)

    def stop(self) -> None:
        """Stop capturing, drain the queue, release resources. Idempotent."""
        with self._lock:
            if self._state in (CaptureState.STOPPED, CaptureState.STOPPING):
                return
            was_failed = self._state is CaptureState.FAILED
            self._state = CaptureState.STOPPING
            self._accepting = False
            if self._source is not None:
                try:
                    self._source.stop()
                except Exception:
                    log.exception("error stopping capture source")
                self._source = None
            self._shutdown_worker()
            self._close_session()
            self._state = CaptureState.FAILED if was_failed else CaptureState.STOPPED
            log.info("capture stopped")

    def stats(self) -> CaptureStats:
        with self._lock:
            self._check_health()
            return CaptureStats(
                self._state, self._iface, self._captured, self._processed, self._dropped,
                self._unsupported, self._errors, self._sink_errors, self._queue.qsize(),
                self._queue.maxsize, self._started_at, self._error)

    # ---- internals -----------------------------------------------------
    def _check_health(self) -> None:
        if self._state is CaptureState.RUNNING and self._source is not None \
                and not self._source.is_alive():
            self._error = self._source.error() or "capture stopped unexpectedly"
            self._state = CaptureState.FAILED
            self._accepting = False
            log.error("capture failed while running: %s", self._error)
            self._close_session()

    def _shutdown_worker(self) -> None:
        self._stop_worker.set()
        if self._worker is not None:
            self._worker.join(timeout=5)
            self._worker = None

    def _reset(self) -> None:
        self._captured = self._processed = self._dropped = 0
        self._unsupported = self._errors = self._sink_errors = 0
        self._error, self._started_at = None, None
        while True:
            try:
                self._queue.get_nowait()
            except queue.Empty:
                break

    def _open_session(self) -> None:
        if self._db is None:
            return
        try:
            self._session_id = start_capture_session(self._db, self._iface)
        except Exception:
            log.exception("could not record capture session start")

    def _close_session(self) -> None:
        if self._db is None or self._session_id is None:
            return
        try:
            end_capture_session(self._db, self._session_id, self._captured, self._processed,
                                self._dropped, self._error)
        except Exception:
            log.exception("could not record capture session end")
        self._session_id = None
