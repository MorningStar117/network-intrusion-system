"""Isolation Forest training with a time-ordered validation split (no leakage; SRS FR-055..061).

Decision rule (documented): anomalous when decision_function < -margin. decision_function is
negative for outliers, so a LARGER margin means FEWER alerts. 'Score' in alerts is this value.
Training never sees attack-labelled data; validation windows are the LAST 20% of the baseline.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import numpy as np

from ..core.exceptions import WifiDefenderError


class TrainingError(WifiDefenderError):
    pass


@dataclass
class ModelBundle:
    scaler: Any
    forest: Any
    feature_names: list[str]
    feature_set_version: str
    sample_count: int
    trained_at: str
    backend: str
    version: str


@dataclass
class TrainResult:
    bundle: ModelBundle
    validation: dict[str, Any] = field(default_factory=dict)


def train_model(X: np.ndarray, feature_names: list[str], feature_set_version: str, margin: float,
                min_samples: int = 120, seed: int = 42, n_estimators: int = 100) -> TrainResult:
    try:
        import sklearn
        from sklearn.ensemble import IsolationForest
        from sklearn.preprocessing import StandardScaler
    except ImportError as exc:                       # no silent substitute model
        raise TrainingError("scikit-learn is not installed; anomaly detection is unavailable") from exc
    if X.ndim != 2 or X.shape[1] != len(feature_names):
        raise TrainingError("training data has the wrong shape for this feature set")
    if not np.isfinite(X).all():
        raise TrainingError("training data contains invalid values")
    if len(X) < min_samples:
        raise TrainingError(f"not enough baseline data: {len(X)} windows, need {min_samples}")
    split = int(len(X) * 0.8)
    train, val = X[:split], X[split:]
    scaler = StandardScaler().fit(train)
    forest = IsolationForest(n_estimators=n_estimators, contamination="auto", random_state=seed)
    forest.fit(scaler.transform(train))
    scores = forest.decision_function(scaler.transform(val))
    flagged = {f"{m:g}": float(np.mean(scores < -m)) for m in (0.0, 0.05, 0.1, 0.2)}
    fp_at_margin = float(np.mean(scores < -margin))
    now = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    bundle = ModelBundle(scaler, forest, list(feature_names), feature_set_version, len(X), now,
                         f"scikit-learn {sklearn.__version__} IsolationForest", now)
    validation = {"n_train": len(train), "n_validation": len(val), "margin": margin,
                  "validation_flagged_fraction_by_margin": flagged,
                  "validation_false_positive_rate": fp_at_margin,
                  "meets_5pct_target": fp_at_margin <= 0.05,
                  "split": "time-ordered 80/20 (validation = last 20% of baseline)"}
    return TrainResult(bundle, validation)
