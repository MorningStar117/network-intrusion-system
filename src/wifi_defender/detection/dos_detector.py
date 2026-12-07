"""DoS-like rate rules over an EXACT sliding 1-second window (plan 7.4, SRS 8.4).

DOS-001 packet rate from one source   DOS-002 SYN-without-ACK rate   DOS-003 ICMP rate
DOS-004 many sources converging on one destination

Why exact sliding windows: fixed one-second buckets let a flood straddling a bucket boundary hide (2500+1500
packets never exceeds 3000/s in either bucket), and two-bucket approximations over-count bursty traffic. Each
source keeps a bounded deque of the timestamps in the last second, so the count is exact. Memory is bounded:
a deque never holds more than 3*threshold+2 entries. Alerts fire the moment a threshold is crossed (low
delay) and re-arm when the rate falls back. Wording is "DoS-like", never "attack".
"""

from __future__ import annotations

from collections import Counter, deque

from ..capture.packet_normalizer import PacketRecord
from ..core.config import Settings
from .base import VISIBILITY, Detector
from .event_models import DetectionEvent, Severity

WINDOW = 1.0


class _Win:
    """Timestamps seen in the last WINDOW seconds, capped so memory stays bounded."""

    __slots__ = ("cap", "dq", "level")

    def __init__(self, threshold: int) -> None:
        self.cap = 3 * threshold + 2
        self.dq: deque[float] = deque()
        self.level = 0                       # highest alert level already raised in this burst

    def add(self, ts: float) -> int:
        dq = self.dq
        cutoff = ts - WINDOW
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= self.cap:
            dq.popleft()
        dq.append(ts)
        return len(dq)


class _Src:
    __slots__ = ("dsts", "icmp", "last", "pkts", "syn")

    def __init__(self, s: Settings) -> None:
        self.pkts, self.syn, self.icmp = _Win(s.dos_pps_threshold), _Win(s.dos_syn_threshold), _Win(s.dos_icmp_threshold)
        self.dsts: deque[str] = deque(maxlen=200)
        self.last = 0.0


class _Dst:
    __slots__ = ("cap", "dq", "last", "level", "srcs")

    def __init__(self, threshold: int) -> None:
        self.cap = 3 * threshold + 2
        self.dq: deque[tuple[float, str]] = deque()
        self.srcs: Counter[str] = Counter()
        self.level = 0
        self.last = 0.0

    def add(self, ts: float, src: str) -> int:
        cutoff = ts - WINDOW
        while self.dq and self.dq[0][0] < cutoff:
            self.srcs[self.dq.popleft()[1]] -= 1
        if len(self.dq) >= self.cap:
            self.srcs[self.dq.popleft()[1]] -= 1
        self.dq.append((ts, src))
        self.srcs[src] += 1
        self.last = ts
        return len(self.dq)

    def distinct(self) -> int:
        return sum(1 for c in self.srcs.values() if c > 0)


class DosDetector(Detector):
    name = "dos"

    def __init__(self, settings: Settings) -> None:
        super().__init__(settings)
        self._src: dict[str, _Src] = {}
        self._dst: dict[str, _Dst] = {}
        self._last_gc = 0.0

    def configure(self, settings: Settings) -> None:
        super().configure(settings)
        self._src.clear()                     # new thresholds => new window capacities
        self._dst.clear()

    def _gc(self, ts: float) -> None:
        if ts - self._last_gc < 30:
            return
        self._last_gc = ts
        for k in [k for k, v in self._src.items() if ts - v.last > 5]:
            del self._src[k]
        for k in [k for k, v in self._dst.items() if ts - v.last > 5]:
            del self._dst[k]

    @staticmethod
    def _level(count: int, thr: int) -> int:
        return 2 if count > 3 * thr else (1 if count > thr else 0)

    def _event(self, rule: str, label: str, rec: PacketRecord, src: str, observed: int, thr: int, st: _Src,
               severity: Severity) -> DetectionEvent:
        top = Counter(st.dsts).most_common(1)[0][0] if st.dsts else None
        return DetectionEvent(
            "DOS", rule, "RULE", severity,
            f"DoS-like traffic: {src} sent {observed} {label} within one second (threshold {thr}). "
            "This is an abnormal rate, not proof of an attack; busy downloads or scans can also cause it.",
            rec.ts, f"dos:{rule}:{src}", source=src, target=top, source_ip=src, source_mac=rec.eth_src,
            evidence={"source": src, "observed_per_s": observed, "threshold_per_s": thr, "window_s": 1,
                      "window_type": "exact sliding", "direction": "source -> destination", "top_destination": top},
            recommended_step="Check what the device is doing; if unexpected, investigate or disconnect it from the "
                             "router's admin page.",
            limitations=VISIBILITY, score=observed / thr)

    def process(self, rec: PacketRecord) -> list[DetectionEvent]:
        if rec.ip_src is None or rec.ip_dst is None:
            return []
        ts, s, src = rec.ts, self.settings, rec.ip_src
        self._gc(ts)
        out: list[DetectionEvent] = []
        st = self._src.get(src)
        if st is None:
            st = self._src[src] = _Src(s)
        st.last = ts
        st.dsts.append(rec.ip_dst)
        trusted = src in s.trusted_ips
        checks = [("pkts", st.pkts, "DOS-001", "packets", s.dos_pps_threshold, ts)]
        if rec.is_syn:
            checks.append(("syn", st.syn, "DOS-002", "TCP SYN packets", s.dos_syn_threshold, ts))
        if rec.proto == "ICMP":
            checks.append(("icmp", st.icmp, "DOS-003", "ICMP packets", s.dos_icmp_threshold, ts))
        for _kind, win, rule, label, thr, t in checks:
            count = win.add(t)
            if trusted:
                continue
            lvl = self._level(count, thr)
            if lvl == 0:
                win.level = 0                 # rate fell back: re-arm
            elif lvl > win.level:
                win.level = lvl
                sev = Severity.HIGH if lvl == 2 and rule != "DOS-003" else Severity.MEDIUM
                out.append(self._event(rule, label, rec, src, count, thr, st, sev))
        d = self._dst.get(rec.ip_dst)
        if d is None:
            d = self._dst[rec.ip_dst] = _Dst(s.dos_pps_threshold)
        count = d.add(ts, src)
        n_src = d.distinct()
        if count > s.dos_pps_threshold and n_src >= 3:
            if d.level < 1:
                d.level = 1
                out.append(DetectionEvent(
                    "DOS", "DOS-004", "RULE", Severity.MEDIUM,
                    f"DoS-like traffic: {rec.ip_dst} received {count} packets within one second from {n_src} "
                    f"different sources (threshold {s.dos_pps_threshold}).",
                    ts, f"dos:DOS-004:{rec.ip_dst}", target=rec.ip_dst,
                    evidence={"destination": rec.ip_dst, "observed_per_s": count, "threshold_per_s": s.dos_pps_threshold,
                              "distinct_sources": n_src, "window_s": 1, "window_type": "exact sliding",
                              "direction": "many sources -> destination"},
                    limitations=VISIBILITY, score=count / s.dos_pps_threshold))
        elif count <= s.dos_pps_threshold:
            d.level = 0
        return out
