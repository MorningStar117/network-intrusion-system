from collections import defaultdict, deque
from ..models import Alert, TCP_SYN, TCP_ACK
from .base import Cooldown


class DosDetector:
    """Per-source rate limits: total packets/s, SYN (no ACK)/s and ICMP/s."""

    def __init__(self, settings):
        self.s = settings
        self.cool = Cooldown(settings.alert_cooldown)
        self.pkts = defaultdict(deque)
        self.syns = defaultdict(deque)
        self.icmp = defaultdict(deque)

    @staticmethod
    def _hit(dq, now):
        dq.append(now)
        while dq and now - dq[0] > 1.0:
            dq.popleft()
        return len(dq)

    def process(self, p):
        src = p.ip_src
        if not src or src in self.s.ignore_sources:
            return []
        now, alerts = p.ts, []
        n = self._hit(self.pkts[src], now)
        if n > self.s.dos_pps_threshold and self.cool.ready(("pps", src), now):
            alerts.append(Alert(now, "DoS attempt", "HIGH", src, p.ip_dst,
                                f"Traffic flood: {n} packets/second from {src}"))
        if p.proto == "TCP" and (p.tcp_flags & (TCP_SYN | TCP_ACK)) == TCP_SYN:
            n = self._hit(self.syns[src], now)
            if n > self.s.dos_syn_threshold and self.cool.ready(("syn", src), now):
                alerts.append(Alert(now, "DoS attempt", "HIGH", src, p.ip_dst,
                                    f"SYN flood: {n} SYN packets/second from {src}"))
        elif p.proto == "ICMP":
            n = self._hit(self.icmp[src], now)
            if n > self.s.dos_icmp_threshold and self.cool.ready(("icmp", src), now):
                alerts.append(Alert(now, "DoS attempt", "HIGH", src, p.ip_dst,
                                    f"ICMP flood: {n} packets/second from {src}"))
        if len(self.pkts) > 3000:       # forget idle sources
            for table in (self.pkts, self.syns, self.icmp):
                for k in [k for k, dq in table.items() if not dq or now - dq[-1] > 5]:
                    del table[k]
        return alerts
