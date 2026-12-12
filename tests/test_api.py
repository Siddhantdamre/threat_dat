import numpy as np
import pytest

from app import create_app
from app.synth import attack, benign
from app.threat_detection import Detector


@pytest.fixture()
def client():
    rng = np.random.default_rng(2)
    app = create_app()
    app.config["DETECTOR"] = Detector(n_estimators=50, range_guard=True).fit(benign(rng, 4000), benign(rng, 4000))
    return app.test_client()


def test_ingest_and_search_without_elasticsearch(client):
    assert client.post("/api/logs", json={"message": "Failed login for admin"}).status_code == 201
    assert client.post("/api/logs", json={"message": "Backup finished"}).status_code == 201
    hits = client.get("/api/search?q=failed login").get_json()
    assert [h["_source"]["message"] for h in hits] == ["Failed login for admin"]


def test_ingest_rejects_bad_body(client):
    assert client.post("/api/logs", json=["nope"]).status_code == 400


def test_detect_flags_a_port_scan(client):
    rng = np.random.default_rng(3)
    rows = np.vstack([benign(rng, 50), attack(rng, "scan", 1)]).tolist()
    body = client.post("/api/detect", json={"sessions": rows}).get_json()
    assert body["checked"] == 51
    assert 50 in {t["index"] for t in body["threats"]}


def test_detect_rejects_wrong_shape(client):
    r = client.post("/api/detect", json={"sessions": [[1, 2, 3]]})
    assert r.status_code == 400 and "features" in r.get_json()
