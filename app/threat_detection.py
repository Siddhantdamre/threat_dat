"""Isolation Forest detector with two ways to turn scores into alerts.

* ``mode="contamination"`` is what the original script did:
  ``IsolationForest(contamination=0.1)``. The threshold is the 10% quantile of the
  training scores, so roughly 10% of any normal day is flagged, attacks or not.
* ``mode="calibrated"`` keeps the forest but sets the threshold on a separate,
  attack-free calibration window so that a chosen share of normal sessions
  (``target_fpr``) is flagged. Alert volume then tracks attacks instead of
  being a fixed quota.

``range_guard=True`` adds a second rule. An Isolation Forest only splits inside
the range it saw in training, so a value far beyond that range scores exactly
like the most extreme training value: a session touching 100,000 ports looks
no stranger than one touching 13 (pinned in tests/test_detector.py). The guard
flags any feature outside the [min, max] of the n-session calibration window.
For an exchangeable normal session each bound is exceeded with probability at
most 1/(n+1), so with d features the guard adds at most 2d/(n+1) false alarms
(0.12% for 6 features and n=10,000); the forest then gets the rest of the budget.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import numpy as np
from sklearn.ensemble import IsolationForest

MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "anomaly_detection_model.pkl"


@dataclass
class Detector:
    mode: str = "calibrated"
    target_fpr: float = 0.002
    contamination: float = 0.1
    n_estimators: int = 200
    random_state: int = 42
    range_guard: bool = False

    def fit(self, baseline: np.ndarray, calibration: np.ndarray | None = None) -> "Detector":
        if self.mode not in ("calibrated", "contamination"):
            raise ValueError("mode must be 'calibrated' or 'contamination'")
        contamination = self.contamination if self.mode == "contamination" else "auto"
        self.forest_ = IsolationForest(
            n_estimators=self.n_estimators, contamination=contamination, random_state=self.random_state
        ).fit(baseline)
        if self.mode == "contamination":
            self.threshold_ = float(self.forest_.offset_)
        else:
            if calibration is None:
                raise ValueError("calibrated mode needs an attack-free calibration window")
            budget = self.target_fpr
            if self.range_guard:
                self.low_, self.high_ = calibration.min(axis=0), calibration.max(axis=0)
                budget = max(budget - 2 * calibration.shape[1] / (len(calibration) + 1), budget / 4)
            # score_samples: lower = more anomalous. Flag the lowest `budget` share.
            self.threshold_ = float(np.quantile(self.forest_.score_samples(calibration), budget))
        if self.range_guard and self.mode != "calibrated":
            raise ValueError("range_guard needs calibrated mode")
        return self

    def scores(self, X: np.ndarray) -> np.ndarray:
        return self.forest_.score_samples(X)

    def out_of_range(self, X: np.ndarray) -> np.ndarray:
        if not self.range_guard:
            return np.zeros(len(X), dtype=bool)
        return ((X < self.low_) | (X > self.high_)).any(axis=1)

    def predict(self, X: np.ndarray) -> np.ndarray:
        """True where the session is flagged."""
        return (self.scores(X) < self.threshold_) | self.out_of_range(X)


def load_model(path: Path = MODEL_PATH) -> Detector | None:
    import joblib

    try:
        return joblib.load(path)
    except FileNotFoundError:
        return None


def detect_threats(rows, detector: Detector | None = None):
    """Return the indices and scores of flagged rows (list of feature vectors)."""
    detector = detector or load_model()
    if detector is None:
        raise RuntimeError(f"No model at {MODEL_PATH}. Run: python train_anomaly_model.py")
    X = np.asarray(rows, dtype=float)
    if X.ndim != 2:
        raise ValueError("rows must be a list of feature vectors")
    scores = detector.scores(X)
    flagged = detector.predict(X)
    return [{"index": int(i), "score": round(float(scores[i]), 4)} for i in np.flatnonzero(flagged)]
