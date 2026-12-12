import numpy as np
import pytest

from app.synth import FEATURES, attack, benign, day
from app.threat_detection import Detector, detect_threats

PORTS = FEATURES.index("distinct_ports")


@pytest.fixture(scope="module")
def windows():
    rng = np.random.default_rng(1)
    return rng, benign(rng, 8000), benign(rng, 6000)


def test_forest_score_saturates_beyond_training_range(windows):
    _, base, cal = windows
    d = Detector(n_estimators=100).fit(base, cal)
    x = np.median(base, axis=0)
    at_max, far = x.copy(), x.copy()
    at_max[PORTS] = base[:, PORTS].max()
    far[PORTS] = 100000
    assert d.scores(far[None])[0] == pytest.approx(d.scores(at_max[None])[0])


def test_contamination_mode_is_an_alert_quota(windows):
    rng, base, _ = windows
    d = Detector(mode="contamination", n_estimators=100).fit(base)
    clean_day = benign(rng, 5000)
    assert 0.07 < d.predict(clean_day).mean() < 0.13  # ~10% flagged with zero attacks


def test_calibrated_mode_hits_its_false_alarm_target(windows):
    rng, base, cal = windows
    d = Detector(target_fpr=0.005, n_estimators=100).fit(base, cal)
    assert d.predict(benign(rng, 20000)).mean() < 0.01


def test_range_guard_catches_scans_the_forest_misses(windows):
    rng, base, cal = windows
    scans = attack(rng, "scan", 400)
    forest = Detector(n_estimators=100).fit(base, cal)
    guarded = Detector(n_estimators=100, range_guard=True).fit(base, cal)
    assert forest.predict(scans).mean() < 0.5
    assert guarded.predict(scans).mean() > 0.95
    assert guarded.predict(benign(rng, 20000)).mean() < 0.006  # bound is 2d/(n+1) + forest share


def test_documented_failure_poisoned_calibration_blinds_the_guard(windows):
    rng, base, _ = windows
    poisoned = np.vstack([benign(rng, 5970), attack(rng, "scan", 30)])  # 0.5% scans
    d = Detector(n_estimators=100, range_guard=True).fit(base, poisoned)
    assert d.predict(attack(rng, "scan", 400)).mean() < 0.3


def test_range_guard_requires_calibrated_mode(windows):
    _, base, _ = windows
    with pytest.raises(ValueError):
        Detector(mode="contamination", range_guard=True, n_estimators=10).fit(base)


def test_detect_threats_returns_flagged_indices(windows):
    rng, base, cal = windows
    d = Detector(n_estimators=100, range_guard=True).fit(base, cal)
    X, labels = day(rng, 2000, 0.05)
    hits = detect_threats(X.tolist(), d)
    flagged = {h["index"] for h in hits}
    assert flagged and sum(labels[i] != "benign" for i in flagged) / len(flagged) > 0.8
