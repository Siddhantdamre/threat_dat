"""The cleaning rules fixed in docs/cross_day/PREREGISTRATION.md, checked on a tiny file."""
import importlib.util
from pathlib import Path

import numpy as np
import pytest

pd = pytest.importorskip("pandas")
spec = importlib.util.spec_from_file_location("cross_day", Path(__file__).resolve().parents[1] / "experiments" / "cross_day.py")
cross_day = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cross_day)


def test_cleaning_drops_headers_infinities_duplicates_and_shortcut_columns(tmp_path, monkeypatch):
    rows = [
        "Dst Port,Protocol,Timestamp,Flow Duration,Tot Fwd Pkts,Label",
        "22,6,14/02/2018 08:31:01,100,3,Benign",
        "22,6,14/02/2018 08:31:02,100,3,Benign",          # duplicate once Timestamp and Dst Port are dropped
        "443,6,14/02/2018 08:31:03,200,4,Benign",
        "Dst Port,Protocol,Timestamp,Flow Duration,Tot Fwd Pkts,Label",  # header repeated mid-file
        "21,6,14/02/2018 08:31:04,inf,9,FTP-BruteForce",   # infinite value
        "21,6,14/02/2018 08:31:05,50,9,FTP-BruteForce",
        "21,6,14/02/2018 08:31:06,50,9,FTP-BruteForce",    # duplicate attack
    ]
    (tmp_path / "Day.csv").write_text("\n".join(rows) + "\n")
    monkeypatch.setattr(cross_day, "DATA", tmp_path)
    monkeypatch.setattr(cross_day, "CACHE", tmp_path / "cache")
    X, y, cols, counts = cross_day.load_day("Day")
    assert cols == ["Protocol", "Flow Duration", "Tot Fwd Pkts"]
    assert counts["raw"] == 7 and counts["clean"] == 5 and counts["deduplicated"] == 3
    assert sorted(y.tolist()) == [0, 0, 1]
    assert np.isfinite(X).all()


def test_rates_reports_recall_and_false_alarms():
    flags = np.array([True, False, True, False])
    y = np.array([1, 1, 0, 0])
    r = cross_day.rates(flags, y)
    assert r["recall"] == 0.5 and r["false_alarm"] == 0.5 and r["attacks"] == 2
