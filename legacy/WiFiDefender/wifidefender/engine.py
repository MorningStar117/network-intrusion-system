"""Detection pipeline: packets -> rules -> traffic windows -> ML -> alerts."""
import queue
import threading
import time
from .anomaly import AnomalyModel, WindowAggregator
from .detectors.arp import ArpDetector
from .detectors.dns import DnsDetector
from .detectors.dos import DosDetector
from .models import Alert

MIN_ML_PACKETS = 10      # ignore near-empty windows for ML alerts
MIN_BASELINE_WINDOWS = 30


class DetectionEngine:
    def __init__(self, settings, store=None):
        self.store = store
        self.on_alert, self.on_stats, self.on_status = [], [], []
        self.q = queue.Queue(maxsize=50000)
        self.running = False
        self.thread = None
        self.packets = self.alerts = self.dropped = 0
        self._ml_last = 0.0
        self._learning = False
        self._base_X, self._base_start, self._base_len = [], None, 0
        self.apply_settings(settings)

    # ---- configuration -------------------------------------------------
    def apply_settings(self, settings):
        self.s = settings
        self.arp, self.dns, self.dos = ArpDetector(settings), DnsDetector(settings), DosDetector(settings)
        self.agg = getattr(self, "agg", None) or WindowAggregator()
        self.model = getattr(self, "model", None) or AnomalyModel(settings.model_path)
        self.model.margin = settings.anomaly_margin
        if not self.model.ready:
            self.model.load()

    def reset_arp_table(self):
        self.arp.reset()

    # ---- threading -----------------------------------------------------
    def start(self):
        if self.running:
            return
        self.running = True
        self.thread = threading.Thread(target=self._loop, daemon=True, name="engine")
        self.thread.start()

    def stop(self):
        self.running = False
        if self.thread:
            self.thread.join(timeout=2)

    def submit(self, pkt):
        try:
            self.q.put_nowait(pkt)
        except queue.Full:
            self.dropped += 1

    def _loop(self):
        while self.running:
            try:
                self.process(self.q.get(timeout=0.5))
            except queue.Empty:
                self.tick(time.time())
            except Exception as exc:      # never let one bad packet kill the pipeline
                self._status(f"Internal error: {exc!r}")

    # ---- processing ----------------------------------------------------
    def process(self, p):
        self.packets += 1
        found = []
        for det in (self.arp, self.dns, self.dos):
            found += det.process(p)
        for win in self.agg.add(p):
            found += self._window(win)
        for a in found:
            self._emit(a)
        return found

    def tick(self, now):
        found = []
        for win in self.agg.tick(now):
            found += self._window(win)
        for a in found:
            self._emit(a)
        return found

    def _window(self, win):
        for cb in self.on_stats:
            cb(win["ts"], win["pps"], win["bps"])
        if self._learning:
            self._collect(win)
            return []
        if (self.s.anomaly_enabled and self.model.ready and win["pkts"] >= MIN_ML_PACKETS
                and win["ts"] - self._ml_last > 10 and self.model.is_anomalous(win["vec"])):
            self._ml_last = win["ts"]
            return [Alert(win["ts"], "Statistical anomaly", "MEDIUM", "", "",
                          f"Unusual traffic pattern: {win['pkts']} packets, "
                          f"{win['bytes'] // 1024} KB in 1 s "
                          f"(score {self.model.score(win['vec']):.2f})")]
        return []

    # ---- baseline learning --------------------------------------------
    def start_baseline(self, seconds=None):
        self._base_X, self._base_start = [], None
        self._base_len = seconds or self.s.baseline_seconds
        self._learning = True
        self._status(f"Learning baseline for {self._base_len} s - use the network normally.")

    @property
    def learning(self):
        return self._learning

    def _collect(self, win):
        if self._base_start is None:
            self._base_start = win["ts"]
        self._base_X.append(win["vec"])
        elapsed = win["ts"] - self._base_start
        if len(self._base_X) % 10 == 0:
            self._status(f"Learning baseline: {int(elapsed)}/{self._base_len} s "
                         f"({len(self._base_X)} windows)")
        if elapsed >= self._base_len and len(self._base_X) >= MIN_BASELINE_WINDOWS:
            self.model.train(self._base_X)
            self._learning = False
            self._status(f"Baseline model trained on {len(self._base_X)} windows and saved "
                         f"({self.model.backend}).")

    # ---- output --------------------------------------------------------
    def _emit(self, alert):
        self.alerts += 1
        if self.store:
            try:
                self.store.add(alert)
            except Exception as exc:
                self._status(f"Could not save alert: {exc!r}")
        for cb in self.on_alert:
            cb(alert)

    def _status(self, msg):
        for cb in self.on_status:
            cb(msg)
