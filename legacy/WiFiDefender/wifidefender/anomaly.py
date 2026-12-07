"""Statistical anomaly detection: 1-second traffic windows + Isolation Forest."""
import os
from collections import Counter
import numpy as np
from .models import TCP_SYN, TCP_ACK

FEATURES = ["pkts", "bytes", "mean_len", "uniq_src", "uniq_dst",
            "arp_frac", "dns_frac", "tcp_frac", "udp_frac", "syn_frac", "top_src_share"]


class WindowAggregator:
    def __init__(self, width: float = 1.0):
        self.width = width
        self._reset(None)

    def _reset(self, start):
        self.start = start
        self.n = self.bytes = self.arp = self.dns = self.tcp = self.udp = self.syn = 0
        self.srcs, self.dsts = Counter(), set()

    def _close(self, end):
        n = max(self.n, 1)
        vec = np.array([
            self.n, self.bytes, self.bytes / n, len(self.srcs), len(self.dsts),
            self.arp / n, self.dns / n, self.tcp / n, self.udp / n, self.syn / n,
            (max(self.srcs.values()) / n) if self.srcs else 0.0], dtype=float)
        win = {"ts": end, "pkts": self.n, "bytes": self.bytes, "vec": vec,
               "pps": self.n / self.width, "bps": self.bytes * 8 / self.width}
        return win

    def add(self, p):
        done = []
        if self.start is None:
            self._reset(p.ts)
        elif p.ts - self.start >= self.width:
            done.append(self._close(p.ts))
            self._reset(p.ts)
        self.n += 1
        self.bytes += p.length
        self.srcs[p.src] += 1
        if p.ip_dst:
            self.dsts.add(p.ip_dst)
        self.arp += p.proto == "ARP"
        self.dns += p.dns is not None
        self.tcp += p.proto == "TCP"
        self.udp += p.proto == "UDP"
        self.syn += p.proto == "TCP" and (p.tcp_flags & (TCP_SYN | TCP_ACK)) == TCP_SYN
        return done

    def tick(self, now):
        """Close the window when traffic stops (called while idle)."""
        if self.start is not None and now - self.start >= self.width:
            win = self._close(now)
            self._reset(None)
            return [win]
        return []


def _c(n):
    """Average path length of an unsuccessful BST search (Liu et al., 2008)."""
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2.0 * (np.log(n - 1) + 0.5772156649) - 2.0 * (n - 1) / n


class SimpleIsolationForest:
    """Small pure-NumPy Isolation Forest (Liu, Ting & Zhou, 2008).

    Used automatically when scikit-learn cannot be loaded (for example when a
    Windows Application Control policy blocks its compiled DLLs).
    decision_function() follows scikit-learn's convention: negative = outlier."""

    def __init__(self, n_estimators=100, max_samples=256, contamination=0.01, random_state=42):
        self.n_estimators, self.max_samples = n_estimators, max_samples
        self.contamination, self.random_state = contamination, random_state
        self.trees, self.psi, self.offset_ = [], 1, 0.0

    def fit(self, X):
        X = np.asarray(X, dtype=float)
        rng = np.random.default_rng(self.random_state)
        n = len(X)
        self.psi = min(self.max_samples, n)
        limit = int(np.ceil(np.log2(max(self.psi, 2))))
        self.trees = []
        for _ in range(self.n_estimators):
            sample = X[rng.choice(n, self.psi, replace=False)]
            self.trees.append(self._build(sample, 0, limit, rng))
        self.offset_ = float(np.percentile(self.score_samples(X), 100.0 * self.contamination))
        return self

    def _build(self, X, depth, limit, rng):
        n = len(X)
        if depth >= limit or n <= 1:
            return ("leaf", n)
        lo, hi = X.min(axis=0), X.max(axis=0)
        usable = np.flatnonzero(hi > lo)
        if len(usable) == 0:
            return ("leaf", n)
        f = int(rng.choice(usable))
        t = float(rng.uniform(lo[f], hi[f]))
        mask = X[:, f] < t
        return ("node", f, t, self._build(X[mask], depth + 1, limit, rng),
                self._build(X[~mask], depth + 1, limit, rng))

    @staticmethod
    def _path(tree, x):
        depth = 0
        while tree[0] == "node":
            tree = tree[3] if x[tree[1]] < tree[2] else tree[4]
            depth += 1
        return depth + _c(tree[1])

    def score_samples(self, X):
        """Negated anomaly score in (-1, 0); lower = more anomalous."""
        X = np.asarray(X, dtype=float)
        norm = _c(self.psi) or 1.0
        out = np.empty(len(X))
        for i, x in enumerate(X):
            mean_path = np.mean([self._path(t, x) for t in self.trees])
            out[i] = -(2.0 ** (-mean_path / norm))
        return out

    def decision_function(self, X):
        return self.score_samples(X) - self.offset_


class AnomalyModel:
    def __init__(self, path: str, margin: float = 0.05):
        self.path, self.margin, self.model = path, margin, None
        self.backend = ""

    @property
    def ready(self) -> bool:
        return self.model is not None

    def load(self) -> bool:
        try:
            import joblib
            if os.path.exists(self.path):
                self.model = joblib.load(self.path)
        except Exception:
            self.model = None
        return self.ready

    def train(self, X) -> None:
        import joblib
        X = np.asarray(X)
        try:
            from sklearn.ensemble import IsolationForest
            self.model = IsolationForest(n_estimators=150, contamination=0.01,
                                         random_state=42).fit(X)
            self.backend = "scikit-learn"
        except Exception:     # scikit-learn missing or blocked (e.g. Application Control)
            self.model = SimpleIsolationForest(n_estimators=150, contamination=0.01).fit(X)
            self.backend = "built-in NumPy fallback"
        joblib.dump(self.model, self.path)

    def score(self, vec) -> float:
        return float(self.model.decision_function([vec])[0])

    def is_anomalous(self, vec) -> bool:
        return self.ready and self.score(vec) < -self.margin
