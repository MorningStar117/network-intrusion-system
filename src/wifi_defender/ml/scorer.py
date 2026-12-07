"""Live scoring and explainable (non-causal) evidence."""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np

from ..detection.event_models import DetectionEvent, Severity
from .trainer import ModelBundle


@dataclass
class ScoreResult:
    decision: float
    anomalous: bool
    deviations: list[tuple[str, float, float]]      # (feature, value, z-score vs baseline)


class AnomalyScorer:
    def __init__(self, bundle: ModelBundle, margin: float) -> None:
        self.bundle, self.margin = bundle, margin

    def score(self, vec: list[float]) -> ScoreResult:
        x = np.array(vec, dtype=float).reshape(1, -1)
        z = self.bundle.scaler.transform(x)[0]
        decision = float(self.bundle.forest.decision_function(self.bundle.scaler.transform(x))[0])
        order = np.argsort(-np.abs(z))[:3]
        dev = [(self.bundle.feature_names[i], float(x[0, i]), float(z[i])) for i in order]
        return ScoreResult(decision, decision < -self.margin, dev)


def anomaly_event(ts: float, res: ScoreResult, bundle: ModelBundle, margin: float,
                  scope: str = "network", mac: str | None = None) -> DetectionEvent:
    top = ", ".join(f"{n} ({z:+.1f} standard deviations from your baseline)" for n, _, z in res.deviations)
    who = "network traffic" if scope == "network" else f"traffic of device {mac}"
    return DetectionEvent(
        "ANOMALY", "ML-001" if scope == "network" else "ML-002", "ML", Severity.LOW,
        f"Unusual {who} compared with your normal baseline. Most unusual: {top}. "
        "An unusual pattern is not proof of an attack or compromise.",
        ts, f"ml:{scope}:{mac or ''}", source=mac, source_mac=mac,
        evidence={"decision_score": round(res.decision, 4), "margin": margin, "scope": scope,
                  "model_version": bundle.version, "feature_set": bundle.feature_set_version,
                  "top_deviations": [{"feature": n, "value": v, "z_score": round(z, 2)}
                                     for n, v, z in res.deviations],
                  "note": "z-scores compare each value with the training baseline; Isolation Forest "
                          "does not give causes"},
        recommended_step="If you were doing something unusual (large download, new device), ignore it. "
                         "Otherwise review recent alerts and devices.",
        limitations="Learned from your own baseline traffic; a different usage pattern looks unusual. "
                    "Secondary to the rule-based detectors.",
        score=res.decision)
