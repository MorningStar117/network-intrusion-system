"""Simulated-scenario evaluation harness. SIMULATED - these are NOT laboratory results.

Runs labelled synthetic attacks through the real detection engine and ML scorer and reports detection rate,
detection delay (in packet time), false alerts per hour and the added value of ML, in the same metric
definitions the laboratory evaluation will use (EVALUATION_REPORT.md). Use it as a regression benchmark.
"""

from __future__ import annotations

import statistics
import sys
from typing import Any

from ..analytics.aggregation import WindowAggregator
from ..analytics.feature_extraction import FEATURE_NAMES, FEATURE_SET_VERSION, extract_features
from ..core.config import Settings
from ..detection.engine import DetectionEngine
from ..ml.scorer import AnomalyScorer
from ..ml.trainer import train_model
from .scenarios import ATTACKS, GW_IP, GW_MAC, _arp, normal_traffic

NETS = ["192.168.1.0/24"]
T0 = 1_700_000_000.0


def _windows(records: list[Any]) -> list[Any]:
    out: list[Any] = []
    agg = WindowAggregator(lambda: NETS, on_network=out.append)
    for r in records:
        agg.on_packet(r)
    agg.flush(records[-1].ts + 10)
    return out


def train_baseline(seconds: int = 900, seed: int = 11, margin: float = 0.05) -> AnomalyScorer:
    wins = _windows(list(normal_traffic(T0, seconds, seed)))
    X = [v for w in wins if (v := extract_features(w))]
    import numpy as np
    return AnomalyScorer(train_model(np.array(X), FEATURE_NAMES, FEATURE_SET_VERSION, margin).bundle, margin)


def _warm_engine(settings: Settings) -> tuple[DetectionEngine, list[Any]]:
    got: list[Any] = []
    eng = DetectionEngine(settings, sink=got.append)
    for r in normal_traffic(T0, 15, seed=3):          # lets bindings/queries settle before the attack
        eng.process(r)
    eng.process(_arp(T0 + 14.9, GW_IP, GW_MAC))       # the gateway binding must have been SEEN to detect a change
    got.clear()
    return eng, got


def run_attack(name: str, repetitions: int, scorer: AnomalyScorer, settings: Settings) -> dict[str, Any]:
    attack, gen = ATTACKS[name]
    rules_hit = ml_hit = both = 0
    delays: list[float] = []
    for rep in range(repetitions):
        eng, got = _warm_engine(settings)
        t_attack = T0 + 15 + 3.0 + (rep % 7) * 0.13
        stream = sorted(list(normal_traffic(T0 + 15, 10, seed=100 + rep)) + gen(t_attack), key=lambda r: r.ts)
        for r in stream:
            eng.process(r)
        hits = [e for e in got if e.rule_id in attack.expected_rules]
        wins = [w for w in _windows(stream) if t_attack - 1 <= w.sec <= t_attack + 2]
        flagged = any((v := extract_features(w)) and scorer.score(v).anomalous for w in wins)
        if hits:
            rules_hit += 1
            delays.append(hits[0].ts - t_attack)
        ml_hit += flagged
        both += bool(hits) or flagged
    n = repetitions
    return {"attack": name, "repetitions": n, "rules_rate": rules_hit / n, "ml_rate": ml_hit / n,
            "combined_rate": both / n, "median_delay_s": statistics.median(delays) if delays else None,
            "max_delay_s": max(delays) if delays else None}


def false_positives(scorer: AnomalyScorer, settings: Settings, seconds: int = 1800, seed: int = 99) -> dict[str, Any]:
    got: list[Any] = []
    eng = DetectionEngine(settings, sink=got.append)
    recs = list(normal_traffic(T0 + 5000, seconds, seed))
    for r in recs:
        eng.process(r)
    wins = _windows(recs)
    flagged = sum(1 for w in wins if (v := extract_features(w)) and scorer.score(v).anomalous)
    hours = seconds / 3600
    sweep = {}
    for m in (0.05, 0.1, 0.15, 0.2):
        s2 = AnomalyScorer(scorer.bundle, m)
        sweep[f"{m:g}"] = sum(1 for w in wins if (v := extract_features(w)) and s2.score(v).anomalous) / max(len(wins), 1)
    return {"margin_sweep_flagged_fraction": sweep, "margin": scorer.margin, "normal_seconds": seconds,
            "rule_alerts": len(got), "rule_alerts_per_hour": len(got) / hours, "windows": len(wins),
            "ml_windows_flagged": flagged, "ml_flagged_fraction": flagged / max(len(wins), 1)}


def evaluate(repetitions: int = 20, normal_seconds: int = 1800) -> dict[str, Any]:
    settings = Settings(gateway_ip=GW_IP)
    scorer = train_baseline()
    return {"label": "SIMULATED scenarios - not laboratory results",
            "attacks": [run_attack(n, repetitions, scorer, settings) for n in ATTACKS],
            "normal": false_positives(scorer, settings, normal_seconds)}


def main() -> int:
    r = evaluate()
    print(r["label"])
    for a in r["attacks"]:
        d = "n/a" if a["median_delay_s"] is None else f"{a['median_delay_s']:.2f}s (max {a['max_delay_s']:.2f}s)"
        print(f"{a['attack']:<26} rules {a['rules_rate']:>4.0%}  ML {a['ml_rate']:>4.0%}  combined {a['combined_rate']:>4.0%}  delay {d}")
    n = r["normal"]
    print("ML flagged fraction of NORMAL windows by margin:", {k: f"{v:.1%}" for k, v in n["margin_sweep_flagged_fraction"].items()})
    print(f"Normal traffic {n['normal_seconds']}s: {n['rule_alerts']} rule alerts ({n['rule_alerts_per_hour']:.1f}/h), "
          f"ML flagged {n['ml_flagged_fraction']:.1%} of {n['windows']} windows")
    return 0


if __name__ == "__main__":
    sys.exit(main())
