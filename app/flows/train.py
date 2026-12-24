"""Trains the flow triage models on the eight CSE-CIC-IDS2018 days in data/cic2018/.

  python -m app.flows.train          → models/flows.joblib  (about 5 minutes)

Two detectors, both held to 1% false alarms on held-out benign flows:
  known   a random forest that names the attack type, for the 14 types in the training data
  unusual an isolation forest plus a range guard, trained on benign flows only, for traffic unlike anything seen
"""
from __future__ import annotations

import json
import time
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier

from .reader import FEATURES, read_flows

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "data" / "cic2018"
MODEL = ROOT / "models" / "flows.joblib"
RESULTS = ROOT / "docs" / "cross_day" / "results.json"
SAMPLE = ROOT / "app" / "static" / "sample_flows.csv"  # held out: the page's demo must be a fair test
FPR, SEED = 0.01, 0
PER_LABEL, BENIGN_PER_DAY = 25_000, 60_000

NAMES = {
    "Benign": "Benign", "SSH-Bruteforce": "SSH brute force", "FTP-BruteForce": "FTP brute force",
    "DoS attacks-GoldenEye": "DoS (GoldenEye)", "DoS attacks-Slowloris": "DoS (Slowloris)",
    "DoS attacks-Hulk": "DoS (Hulk)", "DoS attacks-SlowHTTPTest": "DoS (SlowHTTPTest)",
    "DDOS attack-HOIC": "DDoS (HOIC)", "DDOS attack-LOIC-UDP": "DDoS (LOIC-UDP)", "DDoS attacks-LOIC-HTTP": "DDoS (LOIC-HTTP)",
    "Brute Force -Web": "Web login brute force", "Brute Force -XSS": "Cross-site scripting", "SQL Injection": "SQL injection",
    "Infilteration": "Infiltration", "Infiltration": "Infiltration", "Bot": "Botnet (Ares)",
}


def family(label: str) -> str:
    return NAMES.get(label.strip(), label.strip())


def main() -> None:
    t0 = time.time()
    rng = np.random.default_rng(SEED)
    held = {r.tobytes() for r in read_flows(SAMPLE, drop_duplicates=False).X} if SAMPLE.exists() else set()
    Xs, ys = [], []
    for path in sorted(DATA.glob("*.csv")):
        f = read_flows(path)
        fam = f.labels.map(family).to_numpy()
        ok = np.array([r.tobytes() not in held for r in f.X])
        f.X, fam = f.X[ok], fam[ok]
        keep = []
        for name in np.unique(fam):
            idx = np.flatnonzero(fam == name)
            cap = BENIGN_PER_DAY if name == "Benign" else PER_LABEL
            keep.append(rng.choice(idx, size=min(cap, len(idx)), replace=False))
        keep = np.concatenate(keep)
        Xs.append(f.X[keep]); ys.append(fam[keep])
        print(f"{time.time() - t0:5.0f}s {path.stem}: {len(keep):,} flows kept, {int((~ok).sum())} held out for the demo", flush=True)
    X, y = np.concatenate(Xs), np.concatenate(ys)
    ben = np.flatnonzero(y == "Benign")
    cal = rng.choice(ben, size=len(ben) // 5, replace=False)
    fit = np.setdiff1d(np.arange(len(y)), cal)

    rf = RandomForestClassifier(n_estimators=80, max_depth=24, min_samples_leaf=2, class_weight="balanced",
                                max_samples=250_000, n_jobs=6, random_state=SEED).fit(X[fit], y[fit])
    benign_col = list(rf.classes_).index("Benign")
    known_cal = 1 - rf.predict_proba(X[cal])[:, benign_col]
    known_thr = float(np.quantile(known_cal, 1 - FPR))
    print(f"{time.time() - t0:5.0f}s random forest: {len(rf.classes_)} classes, threshold {known_thr:.3f}", flush=True)

    Xb = X[fit][y[fit] == "Benign"]
    iso = IsolationForest(n_estimators=200, random_state=SEED, n_jobs=6).fit(Xb)
    cal_scores = -iso.score_samples(X[cal])
    lo, hi = X[cal].min(axis=0), X[cal].max(axis=0)
    # the guard and the forest share the 1% budget: calibrate the forest's threshold on flows the guard passes
    inside = ~((X[cal] < lo) | (X[cal] > hi)).any(axis=1)
    unusual_thr = float(np.quantile(cal_scores[inside], 1 - FPR))
    # Score distributions on held-out benign flows, so the page can turn any alert budget into thresholds.
    Q = np.concatenate([np.linspace(0, 0.9, 91), np.linspace(0.9, 1, 2001)[1:]])
    known_q, unusual_q = np.quantile(known_cal, Q), np.quantile(cal_scores[inside], Q)
    guard_rate = float(1 - inside.mean())
    print(f"{time.time() - t0:5.0f}s isolation forest threshold {unusual_thr:.3f}", flush=True)

    honest = {}
    if RESULTS.exists():
        r = json.loads(RESULTS.read_text())
        unseen = sorted(x["random_forest"]["recall"] for x in r["E2"] if x["kind"] == "unseen")
        unseen_an = sorted(x["anomaly"]["recall"] for x in r["E2"] if x["kind"] == "unseen")
        honest = {"shuffled_recall_by_day": {d: v["recall"] for d, v in r["E1"]["random_forest"]["by_day"].items()},
                  "unseen_median_known": float(np.median(unseen)), "unseen_median_unusual": float(np.median(unseen_an)),
                  "unseen_by_day": [{"day": x["held_out"], "family": x["family"], "known": x["random_forest"]["recall"], "unusual": x["anomaly"]["recall"]} for x in r["E2"] if x["kind"] == "unseen"]}
    MODEL.parent.mkdir(exist_ok=True)
    joblib.dump({"rf": rf, "known_thr": known_thr, "iso": iso, "unusual_thr": unusual_thr, "lo": lo, "hi": hi, "Q": Q, "known_q": known_q, "unusual_q": unusual_q, "guard_rate": guard_rate,
                 "medians": dict(zip(FEATURES, np.median(Xb, axis=0).astype(float))), "families": [c for c in rf.classes_ if c != "Benign"],
                 "trained_on": f"CSE-CIC-IDS2018, 8 days, {len(y):,} flows", "fpr": FPR, "honest": honest, "sklearn": __import__("sklearn").__version__}, MODEL, compress=3)
    print(f"{time.time() - t0:5.0f}s saved {MODEL.relative_to(ROOT)} ({MODEL.stat().st_size / 1e6:.0f} MB)")


if __name__ == "__main__":
    main()
