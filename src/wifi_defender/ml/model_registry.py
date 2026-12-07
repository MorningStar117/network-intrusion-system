"""Versioned model storage with SHA-256 verification BEFORE loading (plan 7.5 'safe loading').

Honest limit: joblib uses pickle. The hash protects against corruption and tampering of the stored file,
not against a malicious file the application itself created. Models are never loaded from outside the
registry directory.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
from pathlib import Path
from typing import Any

from ..core.exceptions import WifiDefenderError
from ..storage.database import Database, iso_from_epoch
from .trainer import ModelBundle, TrainResult

log = logging.getLogger(__name__)


class ModelLoadError(WifiDefenderError):
    pass


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class ModelRegistry:
    def __init__(self, db: Database, directory: Path) -> None:
        self.db, self.dir = db, directory
        directory.mkdir(parents=True, exist_ok=True)

    def save(self, result: TrainResult, scope: str = "NETWORK", device_id: str | None = None,
             baseline_start: float | None = None, baseline_end: float | None = None,
             activate: bool = True) -> int:
        import joblib
        b = result.bundle
        name = f"model_{scope.lower()}_{(device_id or 'net')[:8]}_{b.version}.joblib"
        final, tmp = self.dir / name, self.dir / (name + ".tmp")
        joblib.dump(b, tmp)
        os.replace(tmp, final)                       # a failed save never leaves a half-written model
        digest = _sha256(final)
        with self.db.transaction() as conn:
            if activate:
                conn.execute("UPDATE model_profiles SET is_active=0 WHERE scope=? AND device_id IS ?",
                             (scope, device_id))
            cur = conn.execute(
                "INSERT INTO model_profiles(version, scope, device_id, trained_at, feature_set_version, "
                "sample_count, baseline_start, baseline_end, backend, validation_json, model_path, "
                "model_sha256, is_active) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (b.version, scope, device_id, b.trained_at, b.feature_set_version, b.sample_count,
                 iso_from_epoch(baseline_start) if baseline_start else None,
                 iso_from_epoch(baseline_end) if baseline_end else None, b.backend,
                 json.dumps(result.validation), name, digest, int(activate)))
        return int(cur.lastrowid or 0)

    def _load_row(self, row: Any) -> ModelBundle:
        path = (self.dir / row["model_path"]).resolve()
        if self.dir.resolve() not in path.parents:
            raise ModelLoadError("model path is outside the model directory; refusing to load")
        if not path.exists():
            raise ModelLoadError(f"model file missing: {row['model_path']}")
        if _sha256(path) != row["model_sha256"]:
            raise ModelLoadError("model file failed its integrity check (changed or corrupt); not loaded")
        import joblib
        try:
            bundle = joblib.load(path)
        except Exception as exc:
            raise ModelLoadError(f"model could not be loaded: {exc}") from exc
        if not isinstance(bundle, ModelBundle):
            raise ModelLoadError("model file does not contain a Wi-Fi Defender model")
        return bundle

    def load_active(self, scope: str = "NETWORK", device_id: str | None = None) -> ModelBundle | None:
        rows = self.db.query("SELECT * FROM model_profiles WHERE scope=? AND device_id IS ? AND is_active=1 "
                             "ORDER BY model_id DESC LIMIT 1", (scope, device_id))
        return self._load_row(rows[0]) if rows else None

    def active_device_models(self) -> dict[str, ModelBundle]:
        out: dict[str, ModelBundle] = {}
        for row in self.db.query("SELECT * FROM model_profiles WHERE scope='DEVICE' AND is_active=1"):
            try:
                out[row["device_id"]] = self._load_row(row)
            except ModelLoadError as exc:
                log.warning("device model skipped: %s", exc)
        return out

    def list_models(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.db.query("SELECT * FROM model_profiles ORDER BY model_id DESC")]

    def active_info(self) -> dict[str, Any] | None:
        r = self.db.query("SELECT * FROM model_profiles WHERE scope='NETWORK' AND is_active=1 "
                          "ORDER BY model_id DESC LIMIT 1")
        return dict(r[0]) if r else None
