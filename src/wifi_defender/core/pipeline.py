"""Wires capture -> observation -> detection -> aggregation -> ML -> alerts (plan 5.2).

The packet worker thread runs `on_packet`; a separate maintenance thread runs `tick` once a second. Nothing
here is called from the capture callback, and a failure in any stage is isolated and logged.
"""

from __future__ import annotations

import logging
import socket
import threading
import time
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

from ..alerts.alert_service import AlertService
from ..analytics.aggregation import WindowAggregator
from ..analytics.device_profiles import DeviceActivityStore
from ..analytics.feature_extraction import (
    DEVICE_FEATURE_NAMES,
    DEVICE_FEATURE_SET_VERSION,
    FEATURE_NAMES,
    FEATURE_SET_VERSION,
    DeviceWindow,
    NetworkWindow,
    extract_device_features,
    extract_features,
)
from ..app import AppContext
from ..capture.adapter_manager import AdapterInfo
from ..capture.capture_service import CaptureService, CaptureState
from ..capture.network_info import default_gateway, subnet_of
from ..capture.packet_normalizer import PacketRecord
from ..core import paths
from ..core.config import Settings
from ..detection.engine import DetectionEngine
from ..detection.event_models import DetectionEvent, Severity
from ..detection.new_device_detector import new_device_event
from ..discovery.device_discovery import ArpSweeper, SweepResult
from ..discovery.inventory_service import InventoryService
from ..discovery.observation_service import ObservationService
from ..discovery.oui import OuiTable
from ..ml.baseline import BaselineCollector
from ..ml.model_registry import ModelLoadError, ModelRegistry
from ..ml.scorer import AnomalyScorer, anomaly_event
from ..ml.trainer import TrainingError, train_model
from ..network_control.action_service import ActionService
from ..network_control.controller_manager import ControllerManager
from ..storage.retention import cleanup
from ..trust.trust_service import TrustService

log = logging.getLogger(__name__)
PRIVATE = ["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"]
MIN_BASELINE = 120
MIN_DEVICE_SAMPLES = 200


class MonitoringPipeline:
    def __init__(self, ctx: AppContext, capture: CaptureService | None = None,
                 gateway_detector: Callable[[], str | None] = default_gateway,
                 clock: Callable[[], float] = time.time, models_dir: Path | None = None) -> None:
        self.ctx, self.db, self.settings, self.clock = ctx, ctx.database, ctx.settings, clock
        self._gateway_detector = gateway_detector
        self._auto_gw: str | None = None
        self.adapter: AdapterInfo | None = None
        oui = OuiTable()
        if self.settings.oui_file:
            try:
                oui = OuiTable.load(self.settings.oui_file)
            except OSError as exc:
                log.warning("OUI file could not be read: %s", exc)
        self.inventory = InventoryService(self.db, oui, clock)
        self.trust = TrustService(self.db, clock)
        self.alerts = AlertService(self.db, self.inventory, self.settings, clock)
        self.inventory.on_new_device = lambda dev, src, ts: self.alerts.handle(new_device_event(dev, src, ts))
        self.engine = DetectionEngine(self._effective(), sink=self._on_rule_event)
        self.observation = ObservationService(self.inventory, self.local_networks, self.gateway_ip)
        self.activity = DeviceActivityStore(self.db, lambda mac: self.inventory.find_device(mac=mac))
        self.aggregator = WindowAggregator(self.local_networks, self._on_window, self._on_devices)
        self.baseline = BaselineCollector()
        self.registry = ModelRegistry(self.db, (models_dir or paths.app_data_dir() / "models"))
        self.scorer: AnomalyScorer | None = None
        self.device_scorers: dict[str, AnomalyScorer] = {}
        self.model_error: str | None = None
        self.controller = ControllerManager(self.db, self.inventory)
        self.controller.configure(self.settings)
        self.actions = ActionService(self.db, self.inventory, lambda: self.controller.connector,
                                     lambda: self.controller.controller_id, clock)
        self.sweeper = ArpSweeper(self.inventory)
        self.capture = capture or CaptureService(db=self.db)
        self.capture.add_sink(self.on_packet)
        self.stage_errors = 0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_presence = self._last_sync = self._last_retention = self._last_rdns = 0.0
        self._rdns_attempted: set[str] = set()
        self._rdns_busy = False
        self._reported_failure = False
        self._last_dropped = 0
        self.load_models()

    # ---- context -------------------------------------------------------
    def gateway_ip(self) -> str:
        return self.settings.gateway_ip or self._auto_gw or ""

    def local_networks(self) -> list[str]:
        if self.settings.local_networks:
            return self.settings.local_networks
        if self.adapter and self.adapter.ipv4:
            net = subnet_of(self.adapter.ipv4)
            if net:
                return [net]
        return PRIVATE

    def _effective(self) -> Settings:
        return replace(self.settings, gateway_ip=self.gateway_ip())

    def set_adapters(self, adapters: list[AdapterInfo]) -> None:
        self.inventory.self_macs = {a.mac.lower() for a in adapters if a.mac and not a.is_loopback}

    def set_adapter(self, adapter: AdapterInfo | None) -> None:
        self.adapter = adapter
        if not self.settings.gateway_ip:
            try:
                self._auto_gw = self._gateway_detector()
            except Exception:
                self._auto_gw = None
            self.engine.configure(self._effective())

    def apply_settings(self, new: Settings) -> None:
        """Validate, persist and apply settings to the running pipeline."""
        new.save(paths.settings_path())
        old_connector = self.settings.connector
        self.settings = new
        self.ctx.settings = new
        self.alerts.settings = new
        self.engine.configure(self._effective())
        if new.connector != old_connector:
            self.controller.configure(new)
        if self.scorer is not None:
            self.scorer.margin = new.anomaly_margin
            for s in self.device_scorers.values():
                s.margin = new.anomaly_margin

    # ---- hot path (capture worker thread) ------------------------------
    def on_packet(self, rec: PacketRecord) -> None:
        for stage in (self.observation.on_packet, self.engine.process, self.aggregator.on_packet):
            try:
                stage(rec)
            except Exception:
                self.stage_errors += 1
                log.exception("pipeline stage failed")

    def _on_rule_event(self, e: DetectionEvent) -> None:
        if self.baseline.collecting and e.method == "RULE":
            self.baseline.record_alert(e.ts, e.severity.value, e.category, e.description)
        self.alerts.handle(e)

    def _emit(self, e: DetectionEvent) -> None:
        try:
            self.alerts.handle(e)
        except Exception:
            self.stage_errors += 1
            log.exception("alert handling failed")

    def _on_window(self, w: NetworkWindow) -> None:
        vec = extract_features(w)
        if vec is None:
            return
        self.baseline.add_network(vec, float(w.sec + 1))
        sc = self.scorer
        if sc is not None and self.settings.anomaly_enabled and not self.baseline.collecting:
            try:
                res = sc.score(vec)
                if res.anomalous:
                    self._emit(anomaly_event(float(w.sec + 1), res, sc.bundle, sc.margin))
            except Exception:
                self.stage_errors += 1
                log.exception("anomaly scoring failed")        # an ML failure never stops rule detection

    def _on_devices(self, sec: int, devs: dict[str, DeviceWindow]) -> None:
        try:
            self.activity.add(sec, devs)
        except Exception:
            self.stage_errors += 1
            log.exception("device activity store failed")
        for mac, w in devs.items():
            vec = extract_device_features(w)
            if vec is None:
                continue
            self.baseline.add_device(mac, vec)
            did = self.inventory.find_device(mac=mac)
            sc = self.device_scorers.get(did) if did else None
            if sc is not None and self.settings.anomaly_enabled and not self.baseline.collecting:
                try:
                    res = sc.score(vec)
                    if res.anomalous:
                        self._emit(anomaly_event(float(sec + 1), res, sc.bundle, sc.margin, "device", mac))
                except Exception:
                    log.exception("device anomaly scoring failed")

    # ---- ML ------------------------------------------------------------
    def load_models(self) -> None:
        self.model_error = None
        try:
            bundle = self.registry.load_active()
            self.scorer = AnomalyScorer(bundle, self.settings.anomaly_margin) if bundle else None
            self.device_scorers = {d: AnomalyScorer(b, self.settings.anomaly_margin)
                                   for d, b in self.registry.active_device_models().items()}
        except ModelLoadError as exc:
            self.scorer, self.device_scorers = None, {}
            self.model_error = str(exc)
            log.error("active model not loaded: %s", exc)

    def start_baseline(self) -> None:
        self.baseline.start(self.clock())

    def stop_baseline(self) -> None:
        self.baseline.stop(self.clock())

    def train(self, exclude_flagged: bool = True) -> dict[str, Any]:
        """Train from the collected baseline. Raises TrainingError (existing model is kept)."""
        if self.baseline.collecting:
            self.stop_baseline()
        problems = self.baseline.quality_problems(MIN_BASELINE, exclude_flagged=exclude_flagged)
        if problems:
            raise TrainingError(" ".join(problems))
        X, excluded = self.baseline.clean_network_array(exclude_flagged=exclude_flagged)
        res = train_model(X, FEATURE_NAMES, FEATURE_SET_VERSION,
                          self.settings.anomaly_margin, MIN_BASELINE)
        self.registry.save(res, "NETWORK", None, self.baseline.started, self.baseline.ended)
        summary: dict[str, Any] = {"network": res.validation, "samples": res.bundle.sample_count,
                                   "excluded_windows": excluded, "device_models": 0,
                                   "version": res.bundle.version}
        for mac, arr in self.baseline.device_arrays().items():
            did = self.inventory.find_device(mac=mac)
            if did and len(arr) >= MIN_DEVICE_SAMPLES:
                try:
                    dres = train_model(arr, DEVICE_FEATURE_NAMES, DEVICE_FEATURE_SET_VERSION,
                                       self.settings.anomaly_margin, MIN_DEVICE_SAMPLES)
                    self.registry.save(dres, "DEVICE", did, self.baseline.started, self.baseline.ended)
                    summary["device_models"] += 1
                except TrainingError:
                    log.info("device %s baseline not usable", mac)
        self.load_models()
        return summary

    def ml_status(self) -> dict[str, Any]:
        info = self.registry.active_info()
        devs = []
        gw = self.gateway_ip()
        for d in self.baseline.device_summary(MIN_DEVICE_SAMPLES):
            dev = self.inventory.get_device(self.inventory.find_device(mac=d["mac"]) or "")
            name = dev.get("display_name") or dev.get("current_hostname") or d["mac"] if dev else d["mac"]
            if dev and not (dev.get("display_name") or dev.get("current_hostname")) and gw and dev.get("current_ip") == gw:
                name = f"Router / Gateway ({gw})"
            devs.append({**d, "name": name})
        return {"active": info, "error": self.model_error, "baseline": self.baseline.stats(),
                "feature_summary": self.baseline.feature_summary(),
                "device_summary": devs,
                "live_warnings": self.baseline.live_warnings(MIN_BASELINE),
                "scoring": self.scorer is not None and self.settings.anomaly_enabled,
                "device_models": len(self.device_scorers), "margin": self.settings.anomaly_margin,
                "backend": info["backend"] if info else "not trained"}

    # ---- discovery -----------------------------------------------------
    def run_sweep(self, cidr: str, cancel: threading.Event | None = None) -> SweepResult:
        if not self.settings.active_scan_enabled:
            raise PermissionError("Active scanning is disabled. Enable it in Settings (own network only).")
        return self.sweeper.sweep(cidr, self.adapter.name if self.adapter else None, cancel)

    def default_scan_network(self) -> str | None:
        nets = self.local_networks()
        return nets[0] if nets and nets != PRIVATE else None

    # ---- maintenance ---------------------------------------------------
    def start_background(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True, name="pipeline-tick")
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.wait(1.0):
            try:
                self.tick(self.clock())
            except Exception:
                log.exception("maintenance tick failed")

    def tick(self, now: float) -> None:
        self.engine.tick(now)
        self.aggregator.flush(now)
        self.alerts.flush()
        if now - self._last_presence >= 30:
            self._last_presence = now
            self.inventory.refresh_presence(now)
        if (now - self._last_rdns >= 15 and not self._rdns_busy
                and self.capture.stats().state is CaptureState.RUNNING
                and self.adapter is not None and self.adapter.name != "SIMULATOR"):
            self._last_rdns = now
            self._schedule_rdns()
        c = self.controller
        if c.connector is not None and now - self._last_sync >= self.settings.controller_poll_s:
            self._last_sync = now
            c.sync()
        if now - self._last_retention >= 3600:
            self._last_retention = now
            cleanup(self.db, self.settings, now)
        st = self.capture.stats()
        if st.state is CaptureState.FAILED and not self._reported_failure:
            self._reported_failure = True
            self._emit(DetectionEvent("SYSTEM", "SYS-001", "SYSTEM", Severity.HIGH,
                                      f"Packet capture stopped working: {st.error or 'unknown reason'}. "
                                      "Monitoring is NOT active.", now, "sys:capture-failed",
                                      evidence={"interface": st.iface, "error": st.error},
                                      recommended_step="Check the adapter and Npcap, then start monitoring again."))
        elif st.state is not CaptureState.FAILED:
            self._reported_failure = False
        if st.dropped > self._last_dropped:
            self._emit(DetectionEvent("SYSTEM", "SYS-002", "SYSTEM", Severity.LOW,
                                      f"{st.dropped - self._last_dropped} packets were dropped because analysis could not "
                                      "keep up. Some traffic was not analysed.", now, "sys:drops",
                                      evidence={"dropped_total": st.dropped, "queue_capacity": st.queue_capacity}))
            self._last_dropped = st.dropped

    def _schedule_rdns(self) -> None:
        candidates: list[tuple[str, str]] = []
        for d in self.inventory.list_devices():
            ip = (d.get("current_ip") or "").strip()
            if ip and not d.get("current_hostname") and ip not in self._rdns_attempted:
                candidates.append((d["device_id"], ip))
                if len(candidates) >= 4:
                    break
        if not candidates:
            return
        self._rdns_busy = True

        def _worker() -> None:
            try:
                for did, ip in candidates:
                    if self._stop.is_set():
                        break
                    self._rdns_attempted.add(ip)
                    try:
                        host, _, _ = socket.gethostbyaddr(ip)
                        clean = host.strip().rstrip(".")
                        if clean and clean != ip:
                            self.inventory.record_resolved_hostname(did, clean, "RDNS")
                    except OSError:
                        pass
            finally:
                self._rdns_busy = False

        threading.Thread(target=_worker, daemon=True, name="rdns-lookup").start()

    def shutdown(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3)
        self.capture.stop()
        try:
            self.aggregator.flush(self.clock() + 10)
            self.alerts.flush()
            self.activity.flush_all()
        except Exception:
            log.exception("flush on shutdown failed")
        c = self.controller.connector
        if c is not None:
            try:
                c.close()
            except Exception:
                log.exception("closing connector failed")
