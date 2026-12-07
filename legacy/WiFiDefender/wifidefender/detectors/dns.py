from collections import OrderedDict, defaultdict, deque
from ..models import Alert
from .base import Cooldown

QUERY_TTL = 30.0
GRACE = 10.0     # ignore "unsolicited" responses right after capture starts


class DnsDetector:
    """Detects malformed DNS responses, conflicting answers for one query
    (spoofing race), unsolicited responses and DNS response floods."""

    def __init__(self, settings):
        self.s = settings
        self.cool = Cooldown(settings.alert_cooldown)
        self.queries = OrderedDict()         # (txid, qname) -> ts
        self.responses = {}                  # (txid, qname) -> (ts, frozenset(answers))
        self.rate = defaultdict(deque)       # server ip -> response timestamps
        self.first_ts = None

    def process(self, p):
        d = p.dns
        if d is None:
            return []
        now = p.ts
        if self.first_ts is None:
            self.first_ts = now
        key = (d.txid, d.qname.lower())
        if not d.is_response:
            self.queries[key] = now
            while len(self.queries) > 2000:
                self.queries.popitem(last=False)
            return []

        alerts = []
        server = p.ip_src
        if d.malformed and self.cool.ready(("mal", server), now):
            alerts.append(Alert(now, "DNS anomaly", "MEDIUM", server, p.ip_dst,
                                f"Malformed DNS response for '{d.qname}'"))

        dq = self.rate[server]
        dq.append(now)
        while dq and now - dq[0] > 1.0:
            dq.popleft()
        if len(dq) > self.s.dns_response_threshold and self.cool.ready(("flood", server), now):
            alerts.append(Alert(now, "DNS anomaly", "HIGH", server, p.ip_dst,
                                f"DNS response flood: {len(dq)} responses/second"))

        asked = self.queries.get(key)
        if (asked is None or now - asked > QUERY_TTL) and now - self.first_ts > GRACE \
                and self.cool.ready(("unsol", server, d.qname), now):
            alerts.append(Alert(now, "DNS anomaly", "MEDIUM", server, p.ip_dst,
                                f"Unsolicited DNS response for '{d.qname}' (possible cache poisoning)"))

        answers = frozenset(d.answers)
        prev = self.responses.get(key)
        if prev and answers and prev[1] and prev[1] != answers \
                and now - prev[0] < self.s.dns_conflict_window \
                and self.cool.ready(("conflict", d.qname), now):
            alerts.append(Alert(now, "DNS spoofing", "HIGH", server, p.ip_dst,
                                f"Conflicting answers for '{d.qname}': "
                                f"{sorted(prev[1])} vs {sorted(answers)}"))
        self.responses[key] = (now, answers)
        if len(self.responses) > 2000:
            cut = self.s.dns_conflict_window * 2
            self.responses = {k: v for k, v in self.responses.items() if now - v[0] < cut}
        return alerts
