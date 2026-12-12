"""Train the detector and save it to models/anomaly_detection_model.pkl.

The original script read logs.csv (not in the repo), used contamination=0.1 and
saved the model to the working directory, while threat_detection.py loaded it
from models/. This version trains on synthetic attack-free traffic by default
and calibrates the alert threshold on a separate window.

    python train_anomaly_model.py                 # calibrated, 0.2% false alarms, range guard
    python train_anomaly_model.py --mode contamination   # the original behaviour
"""
import argparse

import joblib
import numpy as np

from app.synth import benign
from app.threat_detection import MODEL_PATH, Detector


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["calibrated", "contamination"], default="calibrated")
    ap.add_argument("--target-fpr", type=float, default=0.002)
    ap.add_argument("--no-range-guard", action="store_true")
    ap.add_argument("--seed", type=int, default=0)
    args = ap.parse_args()

    rng = np.random.default_rng(args.seed)
    guard = args.mode == "calibrated" and not args.no_range_guard
    detector = Detector(mode=args.mode, target_fpr=args.target_fpr, range_guard=guard).fit(benign(rng, 20000), benign(rng, 10000))
    MODEL_PATH.parent.mkdir(exist_ok=True)
    joblib.dump(detector, MODEL_PATH)
    print(f"Saved {args.mode} detector (range guard {'on' if guard else 'off'}) (threshold {detector.threshold_:.4f}) to {MODEL_PATH}")


if __name__ == "__main__":
    main()
