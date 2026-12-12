"""Two experiments on synthetic logs; writes docs/results/alert_quota.json.

1. Alert quota. The original model (contamination=0.1) versus the same forest
   with a threshold calibrated to 0.2% false alarms on an attack-free window,
   on days with attack prevalence 0%, 0.1%, 1% and 5%.
2. Baseline poisoning. An attacker already active while the baseline is
   recorded is learned as normal. Recall per attack type when 0%, 0.5% or 2% of
   the baseline (and calibration window) is that attack.

    python experiments/alert_quota.py [--days 5] [--sessions 10000]
"""
import argparse
import json
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.synth import ATTACKS, attack, benign, day  # noqa: E402
from app.threat_detection import Detector  # noqa: E402

PREVALENCES = [0.0, 0.001, 0.01, 0.05]
POISON = [0.0, 0.005, 0.02]


def summarise(flags, labels):
    is_attack = labels != "benign"
    alerts = int(flags.sum())
    tp = int((flags & is_attack).sum())
    out = {
        "alerts": alerts,
        "true_alerts": tp,
        "false_alerts": alerts - tp,
        "precision": round(tp / alerts, 4) if alerts else None,
        "recall": round(tp / int(is_attack.sum()), 4) if is_attack.any() else None,
    }
    out["recall_by_type"] = {k: round(float(flags[labels == k].mean()), 4) for k in ATTACKS if (labels == k).any()}
    return out


def mean_of(rows):
    keys = ["alerts", "true_alerts", "false_alerts", "precision", "recall"]
    out = {}
    for k in keys:
        vals = [r[k] for r in rows if r[k] is not None]
        out[k] = round(float(np.mean(vals)), 4) if vals else None
    types = rows[0]["recall_by_type"].keys()
    out["recall_by_type"] = {t: round(float(np.mean([r["recall_by_type"][t] for r in rows])), 4) for t in types}
    return out


def poisoned_window(rng, n, kind, share):
    k = int(round(n * share))
    X = benign(rng, n - k)
    return np.vstack([X, attack(rng, kind, k)]) if k else X


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--days", type=int, default=10)
    ap.add_argument("--sessions", type=int, default=10000)
    ap.add_argument("--seed", type=int, default=20261212)
    ap.add_argument("--out", default=str(Path(__file__).resolve().parent.parent / "docs" / "results" / "alert_quota.json"))
    args = ap.parse_args()

    rng = np.random.default_rng(args.seed)
    baseline, calibration = benign(rng, 20000), benign(rng, 10000)
    detectors = {
        "contamination_0.1 (original)": Detector(mode="contamination").fit(baseline),
        "calibrated_fpr_0.2%": Detector(mode="calibrated", target_fpr=0.002).fit(baseline, calibration),
        "calibrated_0.2% + range_guard": Detector(mode="calibrated", target_fpr=0.002, range_guard=True).fit(
            baseline, calibration),
    }
    quota = {}
    for p in PREVALENCES:
        days = [day(rng, args.sessions, p) for _ in range(args.days)]
        quota[str(p)] = {name: mean_of([summarise(d.predict(X), y) for X, y in days]) for name, d in detectors.items()}

    poisoning = {}
    test_days = [day(rng, args.sessions, 0.01) for _ in range(args.days)]
    for kind in ATTACKS:
        poisoning[kind] = {}
        for share in POISON:
            base_w, cal_w = poisoned_window(rng, 20000, kind, share), poisoned_window(rng, 10000, kind, share)
            row = {}
            for label, guard in (("forest", False), ("forest+guard", True)):
                d = Detector(mode="calibrated", target_fpr=0.002, range_guard=guard).fit(base_w, cal_w)
                flags = [(d.predict(X), y) for X, y in test_days]
                row[label] = {
                    "recall": round(float(np.mean([f[y == kind].mean() for f, y in flags])), 4),
                    "false_alerts_per_day": round(float(np.mean([(f & (y == "benign")).sum() for f, y in flags])), 1),
                }
            poisoning[kind][str(share)] = row

    result = {
        "generated_by": "python experiments/alert_quota.py",
        "seed": args.seed, "days_per_setting": args.days, "sessions_per_day": args.sessions,
        "data": "synthetic (app/synth.py); no real logs",
        "alert_quota": quota,
        "baseline_poisoning": poisoning,
    }
    Path(args.out).parent.mkdir(exist_ok=True)
    Path(args.out).write_text(json.dumps(result, indent=2) + "\n")

    print(f"{'prevalence':>10} {'detector':<30} {'alerts/day':>10} {'false':>7} {'precision':>9} {'recall':>7}")
    for p, row in quota.items():
        for name, r in row.items():
            prec = "-" if r["precision"] is None else f"{r['precision']:.3f}"
            rec = "-" if r["recall"] is None else f"{r['recall']:.3f}"
            print(f"{float(p):>10.3%} {name:<30} {r['alerts']:>10.0f} {r['false_alerts']:>7.0f} {prec:>9} {rec:>7}")
    print("\nrecall when the baseline already contains the attack (calibrated detector):")
    for kind, row in poisoning.items():
        for label in ("forest", "forest+guard"):
            print(f"  {kind:<11} {label:<13}" + "  ".join(
                f"{float(s):.1%} poisoned -> {v[label]['recall']:.3f}" for s, v in row.items()))


if __name__ == "__main__":
    main()
