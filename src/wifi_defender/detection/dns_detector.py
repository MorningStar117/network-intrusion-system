"""DNS anomaly rules (plan 7.3, SRS 8.3).

DNS-001  two different answers to the SAME query (same client, transaction ID and name)
DNS-002  response with no matching observed query, or from a server other than the one asked
DNS-003  malformed DNS message
DNS-004  abnormal rate of DNS responses from one server
"Unmatched" is not "forged": wording reflects that. DoH/DoT is not inspectable by design.
"""

from __future__ import annotations

from collections import OrderedDict, defaultdict

from ..capture.packet_normalizer import PacketRecord
from ..core.config import Settings
from .base import VISIBILITY, Detector
from .event_models import DetectionEvent, Severity

QUERY_TIMEOUT = 10.0
GRACE = 5.0            # ignore "unmatched" right after monitoring starts (queries not yet seen)
MAX_STATE = 20_000


class DnsDetector(Detector):
    name = "dns"

    def __init__(self, settings: Settings) -> None:
        super().__init__(settings)
        self._pending: OrderedDict[tuple[str, int, str], tuple[str, float]] = OrderedDict()
        self._answered: OrderedDict[tuple[str, int, str], tuple[tuple[int, frozenset[str]], str, float]] = OrderedDict()
        self._flood: dict[str, int] = defaultdict(int)
        self._flood_sec = -1
        self._first_ts: float | None = None

    @staticmethod
    def _trim(d: OrderedDict) -> None:  # type: ignore[type-arg]
        while len(d) > MAX_STATE:
            d.popitem(last=False)

    def process(self, rec: PacketRecord) -> list[DetectionEvent]:
        d = rec.dns
        if d is None or rec.ip_src is None or rec.ip_dst is None:
            return []
        ts = rec.ts
        if self._first_ts is None:
            self._first_ts = ts
        events: list[DetectionEvent] = []
        if d.malformed:
            events.append(DetectionEvent(
                "DNS", "DNS-003", "RULE", Severity.LOW,
                f"A malformed DNS message was seen from {rec.ip_src}. It may be a faulty device "
                "or crafted traffic.", ts, f"dns:malformed:{rec.ip_src}", source=rec.ip_src,
                target=rec.ip_dst, source_ip=rec.ip_src, source_mac=rec.eth_src,
                evidence={"src": rec.ip_src, "dst": rec.ip_dst, "txid": d.txid},
                limitations=VISIBILITY))
            if d.txid is None:
                return events
        if d.txid is None:
            return events
        qname = d.qname.lower()
        if not d.is_response:
            self._pending[(rec.ip_src, d.txid, qname)] = (rec.ip_dst, ts)
            self._trim(self._pending)
            return events

        client, server = rec.ip_dst, rec.ip_src
        sec = int(ts)
        if sec != self._flood_sec:
            self._flood.clear()
            self._flood_sec = sec
        self._flood[server] += 1
        thr = self.settings.dns_response_threshold
        if self._flood[server] == thr + 1:
            events.append(DetectionEvent(
                "DNS", "DNS-004", "RULE", Severity.MEDIUM,
                f"Unusually many DNS responses per second from {server} (more than {thr}).",
                ts, f"dns:flood:{server}", source=server, source_ip=server, source_mac=rec.eth_src,
                evidence={"server": server, "threshold_per_s": thr, "window_s": 1},
                limitations=VISIBILITY, score=float(self._flood[server]) / thr))

        key = (client, d.txid, qname)
        asked = self._pending.get(key)
        in_grace = ts - self._first_ts < GRACE
        if asked is None or ts - asked[1] > QUERY_TIMEOUT:
            if not in_grace:
                events.append(DetectionEvent(
                    "DNS", "DNS-002", "RULE", Severity.MEDIUM,
                    f"A DNS response for '{qname}' from {server} arrived without a matching "
                    "query this computer saw. This is 'unmatched', not proof of forgery "
                    "(for example the query may have been sent before monitoring started).",
                    ts, f"dns:unmatched:{server}:{client}", source=server, target=client,
                    source_ip=server, source_mac=rec.eth_src,
                    evidence={"qname": qname, "txid": d.txid, "server": server, "client": client},
                    recommended_step="Repeat the action; if it recurs for many names, investigate.",
                    limitations=VISIBILITY))
        elif asked[0] != server:
            events.append(DetectionEvent(
                "DNS", "DNS-002", "RULE", Severity.MEDIUM,
                f"The DNS answer for '{qname}' came from {server}, but the query was sent to "
                f"{asked[0]}. Some networks do this legitimately.",
                ts, f"dns:wrongserver:{server}:{client}", source=server, target=client,
                source_ip=server, source_mac=rec.eth_src,
                evidence={"qname": qname, "queried_server": asked[0], "answering_server": server},
                limitations=VISIBILITY))

        sig = (d.rcode, frozenset(d.answers))
        prior = self._answered.get(key)
        if prior is not None and prior[0] != sig and ts - prior[2] <= self.settings.dns_conflict_window_s:
            events.append(DetectionEvent(
                "DNS", "DNS-001", "RULE", Severity.HIGH,
                f"Possible DNS spoofing: two different answers for the same query '{qname}' "
                f"arrived within {self.settings.dns_conflict_window_s:g} s "
                f"(from {prior[1]} and {server}).",
                ts, f"dns:conflict:{client}:{qname}", source=server, target=client,
                source_ip=server, source_mac=rec.eth_src,
                evidence={"qname": qname, "txid": d.txid, "first_answer": sorted(prior[0][1]),
                          "first_server": prior[1], "second_answer": sorted(sig[1]),
                          "second_server": server,
                          "gap_s": round(ts - prior[2], 3)},
                recommended_step="Do not enter passwords on sites you just visited; reconnect "
                                 "and tell the network administrator.",
                limitations=VISIBILITY, score=1.0))
        else:
            self._answered[key] = (sig, server, ts)
            self._trim(self._answered)
        return events
