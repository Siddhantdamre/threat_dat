"""Flow triage: the reader copes with real export dialects, and the page's API answers usefully."""
import io

import numpy as np
import pytest

pytest.importorskip("pandas")
from sklearn.ensemble import IsolationForest, RandomForestClassifier  # noqa: E402

from app import create_app  # noqa: E402
from app.flows import analyze  # noqa: E402
from app.flows.reader import FEATURES, _ALIASES_2017, read_flows  # noqa: E402

REV = {v: k for k, v in _ALIASES_2017.items()}


def csv(rows, cols, label=True):
    head = ",".join(cols + (["Label"] if label else []))
    return (head + "\n" + "\n".join(",".join(map(str, r)) for r in rows) + "\n").encode()


def flow(i, attack=False):
    v = [6] + [float((i * 7 + j) % 50 + (500 if attack else 0)) for j in range(len(FEATURES) - 1)]
    return v + (["Bot" if attack else "Benign"])


def test_2017_names_with_stray_spaces_read_like_2018():
    cols17 = [(" " + REV.get(f, f)) for f in FEATURES if f != "Protocol"]  # 2017 files have no Protocol column
    rows = [flow(i)[1:] for i in range(20)]
    f = read_flows(csv(rows, cols17))
    assert f.dialect.startswith("CIC-IDS2017")
    assert f.X.shape == (20, len(FEATURES))
    assert any("missing" in c["title"] for c in f.checks)  # Protocol is filled, and the page says so


def test_repeated_headers_infinities_and_duplicates_are_reported():
    rows = [flow(i) for i in range(10)] + [flow(0), flow(1)] + [["Protocol"] + FEATURES[1:] + ["Label"]]
    rows.append([6, "Infinity"] + [1] * (len(FEATURES) - 2) + ["Benign"])
    f = read_flows(csv(rows, FEATURES))
    titles = " | ".join(c["title"] for c in f.checks)
    assert "Repeated header" in titles and "broken values" in titles and "duplicates" in titles
    assert f.counts["analysed"] == 10


def test_spreadsheet_row_limit_is_flagged(monkeypatch):
    monkeypatch.setitem(__import__("app.flows.reader", fromlist=["x"]).SPREADSHEET_LIMITS, 12, "test sheet")
    f = read_flows(csv([flow(i) for i in range(12)], FEATURES))
    assert any("truncated" in c["title"] for c in f.checks)


def test_not_a_flow_file_gets_a_readable_error():
    with pytest.raises(ValueError, match="CICFlowMeter"):
        read_flows(b"name,age\nada,36\n")


@pytest.fixture()
def tiny_model(monkeypatch):
    rng = np.random.default_rng(0)
    Xb = rng.normal(20, 5, (400, len(FEATURES))).astype(np.float32)
    Xa = rng.normal(520, 5, (100, len(FEATURES))).astype(np.float32)
    X = np.vstack([Xb, Xa]); y = np.array(["Benign"] * 400 + ["Botnet (Ares)"] * 100)
    rf = RandomForestClassifier(n_estimators=10, random_state=0).fit(X, y)
    iso = IsolationForest(n_estimators=20, random_state=0).fit(Xb)
    Q = np.linspace(0, 1, 101)
    m = {"rf": rf, "iso": iso, "known_thr": 0.5, "unusual_thr": 0.7, "lo": Xb.min(0), "hi": Xb.max(0), "Q": Q,
         "known_q": np.quantile(1 - rf.predict_proba(Xb)[:, 0], Q), "unusual_q": np.quantile(-iso.score_samples(Xb), Q),
         "medians": {f: 20.0 for f in FEATURES}, "families": ["Botnet (Ares)"], "trained_on": "test", "fpr": 0.01, "honest": {}}
    monkeypatch.setattr(analyze, "load_model", lambda *a, **k: m)
    return rng


def test_api_flags_known_attacks_and_scores_itself(tiny_model):
    rng = tiny_model
    rows = [[*rng.normal(20, 5, len(FEATURES)).round(3), "Benign"] for _ in range(200)]
    rows += [[*rng.normal(520, 5, len(FEATURES)).round(3), "Bot"] for _ in range(20)]
    client = create_app().test_client()
    r = client.post("/api/flows/analyze", data={"file": (io.BytesIO(csv(rows, FEATURES)), "x.csv"), "budget": "0.01"})
    body = r.get_json()
    assert r.status_code == 200, body
    assert body["summary"]["known"] >= 20
    assert body["evaluation"]["caught"] == 1.0
    assert body["by_type"][0]["type"] == "Botnet (Ares)"


def test_api_errors_are_readable(tiny_model):
    client = create_app().test_client()
    assert "Choose a CSV" in client.post("/api/flows/analyze", data={}).get_json()["error"]
    bad = client.post("/api/flows/analyze", data={"file": (io.BytesIO(b"a,b\n1,2\n"), "x.csv")})
    assert bad.status_code == 400 and "CICFlowMeter" in bad.get_json()["error"]
    assert client.post("/api/flows/analyze", data={"budget": "lots"}).status_code == 400


def test_page_is_served():
    r = create_app().test_client().get("/")
    assert r.status_code == 200 and b"Flow triage" in r.data


@pytest.mark.parametrize("wrap", ["gzip", "zip", "semicolon", "bom"])
def test_common_file_variants_read_the_same(wrap):
    import gzip
    import zipfile
    data = csv([flow(i) for i in range(15)], FEATURES)
    if wrap == "gzip":
        data = gzip.compress(data)
    elif wrap == "zip":
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w") as z:
            z.writestr("flows.csv", data)
        data = b.getvalue()
    elif wrap == "semicolon":
        data = data.replace(b",", b";")
    else:
        data = b"\xef\xbb\xbf" + data
    f = read_flows(data)
    assert f.X.shape == (15, len(FEATURES)) and f.labels is not None


def test_excel_workbook_is_refused_with_advice():
    import zipfile
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("xl/workbook.xml", "<x/>")
    with pytest.raises(ValueError, match="Save it as CSV"):
        read_flows(b.getvalue())


def test_empty_file():
    with pytest.raises(ValueError, match="empty"):
        read_flows(b"")


def test_stream_without_seekable_method():
    class OldSpooled:  # Python 3.10's SpooledTemporaryFile: seek() but no seekable()
        def __init__(self, data):
            self._b = io.BytesIO(data)
        def read(self, n=-1):
            return self._b.read(n)
        def seek(self, pos, whence=0):
            return self._b.seek(pos, whence)
    f = read_flows(OldSpooled(csv([flow(i) for i in range(5)], FEATURES)))
    assert f.X.shape[0] == 5
