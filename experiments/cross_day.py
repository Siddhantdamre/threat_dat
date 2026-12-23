"""Cross-day test on CSE-CIC-IDS2018, as fixed in docs/cross_day/PREREGISTRATION.md.

E1: pool all days, random 70/30 split (the benchmark test).
E2: leave one day out; the held-out day's attack family is unseen (the honest test).
Both detectors get the same alert budget: a threshold at 1% false alarms on held-out
training-day benign flows.

Run:  python experiments/cross_day.py            (expects data/cic2018/<day>.csv)
Out:  docs/cross_day/results.json
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data" / "cic2018"
CACHE = DATA / "cache"
OUT = ROOT / "docs" / "cross_day" / "results.json"

DAYS = {
    "Wednesday-14-02-2018": "brute force",
    "Thursday-15-02-2018": "DoS (GoldenEye, Slowloris)",
    "Friday-16-02-2018": "DoS (SlowHTTPTest, Hulk)",
    "Wednesday-21-02-2018": "DDoS (LOIC-UDP, HOIC)",
    "Thursday-22-02-2018": "web",
    "Friday-23-02-2018": "web",
    "Wednesday-28-02-2018": "infiltration",
    "Friday-02-03-2018": "botnet",
}
WEB = ["Thursday-22-02-2018", "Friday-23-02-2018"]
MAX_BENIGN, MAX_ATTACK, SEED, FPR = 150_000, 30_000, 0, 0.01
DROP = ["Timestamp", "Dst Port"]


def log(*a: object) -> None:
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def load_day(day: str) -> tuple[np.ndarray, np.ndarray, list[str], dict]:
    """Cleaned, de-duplicated and sampled flows for one day: X, y (1 = attack), feature names, counts."""
    CACHE.mkdir(parents=True, exist_ok=True)
    cached = CACHE / f"{day}.npz"
    if cached.exists():
        z = np.load(cached, allow_pickle=True)
        return z["X"], z["y"], list(z["cols"]), json.loads(str(z["counts"]))
    df = pd.read_csv(DATA / f"{day}.csv", low_memory=False)
    counts = {"raw": len(df)}
    df = df[df["Label"] != "Label"]  # header lines repeated inside some files
    labels = df.pop("Label").astype(str)
    df = df.drop(columns=[c for c in DROP if c in df.columns]).apply(pd.to_numeric, errors="coerce")
    df["__label"] = labels.values
    df = df.replace([np.inf, -np.inf], np.nan).dropna()
    counts["clean"] = len(df)
    df = df.drop_duplicates()
    counts["deduplicated"] = len(df)
    counts["labels"] = df["__label"].value_counts().to_dict()
    rng = np.random.default_rng(SEED)
    ben = df[df["__label"] == "Benign"]
    att = df[df["__label"] != "Benign"]
    ben = ben.iloc[rng.permutation(len(ben))[:MAX_BENIGN]]
    att = att.iloc[rng.permutation(len(att))[:MAX_ATTACK]]
    both = pd.concat([ben, att])
    y = (both.pop("__label") != "Benign").to_numpy(np.int8)
    cols = list(both.columns)
    X = both.to_numpy(np.float32)
    counts["sampled_benign"], counts["sampled_attack"] = int((y == 0).sum()), int(y.sum())
    np.savez(cached, X=X, y=y, cols=np.array(cols, dtype=object), counts=json.dumps(counts))
    return X, y, cols, counts


def split_benign_cal(X: np.ndarray, y: np.ndarray, rng: np.random.Generator, frac: float = 0.2):
    """Hold out a share of benign flows for threshold calibration; everything else is for fitting."""
    ben = np.flatnonzero(y == 0)
    cal = rng.choice(ben, size=int(frac * len(ben)), replace=False)
    fit = np.setdiff1d(np.arange(len(y)), cal)
    return fit, cal


def rf_detector(Xfit, yfit, Xcal):
    rf = RandomForestClassifier(n_estimators=100, class_weight="balanced", max_samples=200_000, n_jobs=6, random_state=SEED)
    rf.fit(Xfit, yfit)
    thr = float(np.quantile(rf.predict_proba(Xcal)[:, 1], 1 - FPR))
    return lambda X: rf.predict_proba(X)[:, 1] > thr


def anomaly_detector(Xben_fit, Xcal):
    iso = IsolationForest(n_estimators=200, random_state=SEED, n_jobs=6).fit(Xben_fit)
    thr = float(np.quantile(-iso.score_samples(Xcal), 1 - FPR))
    lo, hi = Xcal.min(axis=0), Xcal.max(axis=0)
    def flag(X):
        return (-iso.score_samples(X) > thr) | (X < lo).any(axis=1) | (X > hi).any(axis=1)
    return flag


def rates(flags: np.ndarray, y: np.ndarray) -> dict:
    return {"recall": float(flags[y == 1].mean()) if (y == 1).any() else None,
            "false_alarm": float(flags[y == 0].mean()), "attacks": int(y.sum()), "benign": int((y == 0).sum())}


def main() -> None:
    days = {d: load_day(d) for d in DAYS}
    cols0 = days[next(iter(DAYS))][2]
    for d, (_, _, cols, counts) in days.items():
        assert cols == cols0, f"{d} has different columns"
        log(d, counts)
    results: dict = {"features": cols0, "days": {d: days[d][3] for d in DAYS}, "E1": {}, "E2": []}
    rng = np.random.default_rng(SEED)

    # ---- E1: the benchmark test
    X = np.concatenate([days[d][0] for d in DAYS]); y = np.concatenate([days[d][1] for d in DAYS])
    day_of = np.concatenate([[d] * len(days[d][1]) for d in DAYS])
    idx = rng.permutation(len(y)); cut = int(0.7 * len(y)); tr, te = idx[:cut], idx[cut:]
    fit, cal = split_benign_cal(X[tr], y[tr], rng)
    log("E1 random forest")
    rf = rf_detector(X[tr][fit], y[tr][fit], X[tr][cal])
    f = rf(X[te])
    results["E1"]["random_forest"] = rates(f, y[te]) | {"by_day": {d: rates(f[day_of[te] == d], y[te][day_of[te] == d]) for d in DAYS}}
    log("E1 anomaly")
    ben_fit = X[tr][fit][y[tr][fit] == 0]
    an = anomaly_detector(ben_fit, X[tr][cal])
    f = an(X[te])
    results["E1"]["anomaly"] = rates(f, y[te]) | {"by_day": {d: rates(f[day_of[te] == d], y[te][day_of[te] == d]) for d in DAYS}}
    log("E1", {k: (round(v["recall"], 3), round(v["false_alarm"], 4)) for k, v in results["E1"].items()})

    # ---- E2: leave one day out
    folds = [(d, [o for o in DAYS if o != d], "unseen" if d not in WEB else "seen family") for d in DAYS]
    folds += [(d, [o for o in DAYS if o not in WEB], "unseen") for d in WEB]
    for held, train_days, kind in folds:
        Xtr = np.concatenate([days[d][0] for d in train_days]); ytr = np.concatenate([days[d][1] for d in train_days])
        Xte, yte = days[held][0], days[held][1]
        fit, cal = split_benign_cal(Xtr, ytr, rng)
        log("E2", held, kind)
        rf = rf_detector(Xtr[fit], ytr[fit], Xtr[cal])
        an = anomaly_detector(Xtr[fit][ytr[fit] == 0], Xtr[cal])
        row = {"held_out": held, "family": DAYS[held], "kind": kind, "random_forest": rates(rf(Xte), yte), "anomaly": rates(an(Xte), yte)}
        results["E2"].append(row)
        log("   rf", row["random_forest"], "| anomaly", row["anomaly"])
        OUT.write_text(json.dumps(results, indent=1) + "\n")
    OUT.write_text(json.dumps(results, indent=1) + "\n")
    log("done ->", OUT)


if __name__ == "__main__":
    sys.exit(main())
