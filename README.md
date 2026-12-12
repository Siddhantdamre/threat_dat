# threat_dat

Isolation Forest anomaly detection for security logs, a Flask API around it, and
two measured failure modes that matter more than the model choice.

## Headline

On synthetic session logs with labelled attacks (`python experiments/alert_quota.py`,
10 days of 10,000 sessions per setting, results in
[`docs/results/alert_quota.json`](docs/results/alert_quota.json)):

| Detector | Alerts on a day with **zero** attacks | Alerts/day at 1% attacks | Precision | Recall |
| --- | ---: | ---: | ---: | ---: |
| Original: `IsolationForest(contamination=0.1)` | 1,021 | 1,115 | 8.7% | 97.3% |
| Same forest, threshold calibrated to 0.2% false alarms | 16 | 53 | 67.4% | 35.7% |
| Calibrated + range guard (this repo's default) | 22 | 92 | 77.6% | 71.7% |

1. **`contamination=0.1` is an alert quota, not a sensitivity setting.** It puts the
   threshold at the 10% quantile of the training scores, so about 10% of every normal
   day is flagged whether or not anything is happening: 1,021 alerts on a day with no
   attacks at all. Its 97% recall is bought with roughly 1,000 false alerts a day.
2. **Isolation Forest cannot see past its training range.** Its trees only split
   inside the values they were trained on, so a session touching 100,000 ports scores
   exactly like the busiest normal session seen in training (13 ports in one seeded run; the saturation itself is pinned in the tests). Port scans (40-800 ports) were
   caught 6% of the time by the calibrated forest. A range guard (flag any feature
   outside the min/max of the attack-free calibration window) catches 100% of scans and
   sprays. Its false-alarm cost has a distribution-free bound: at most 2d/(n+1)
   for d features and n calibration sessions (0.12% here); measured total false alarms
   rose from 16 to 22 a day.
3. **Both are blind to an attacker who was there first.** If the baseline and
   calibration window already contain the attack, it is learned as normal. With 0.5%
   of the baseline being port scans, guarded recall on scans falls from 100% to 8%; for
   password spraying from 100% to 5%. With 2% poisoning every attack type is below 11%
   recall for both detectors. The guard is the more fragile of the two because a
   min/max moves with a single poisoned session.

What this does not show: the data is synthetic (`app/synth.py`: six features per
session, four attack types, Gaussian/Poisson benign traffic). Real logs have heavier
tails and drift, so the absolute numbers will not transfer. The two mechanisms (fixed
quota, bounded range) are properties of the method, and the tests pin them.

## Quickstart

```bash
pip install -r requirements.txt
python -m pytest -q tests                  # 11 tests, ~10 s
python train_anomaly_model.py              # writes models/anomaly_detection_model.pkl
python run.py                              # API on http://localhost:5000
python experiments/alert_quota.py          # regenerates the table (~2 min)
```

Example request (feature order: failed_logins, log_bytes_out, distinct_ports,
log_duration, hour_sin, hour_cos):

```bash
curl -X POST localhost:5000/api/detect -H "Content-Type: application/json" \
     -d '{"sessions": [[0, 8.1, 4, 4.0, 0.0, -1.0], [0, 6.0, 500, 3.0, 0.0, -1.0]]}'
```

`/api/logs` (POST) and `/api/search?q=` (GET) store and search log messages in memory,
or in Elasticsearch when `ELASTICSEARCH_URL` is set.

## What changed from the 2025 prototype

The original upload could not run: `routes.py` used the blueprint before defining
it, `/detect` called `detect_threats()` with no data, the model was saved to one path
and loaded from another, `logs.csv` was not in the repo, and the backend modules sat
at the root while `run.py` imported them from `app/`. These are fixed; the
`contamination=0.1` model is kept as `Detector(mode="contamination")` so it can be
compared.

Not yet wired or tested: the React files (`App.js`, `Dashboard.js`, `ThreatChart.js`,
`api.js`), the Dockerfile and `docker-compose.yml` (which reference `./backend`,
`./frontend` and `./scripts` folders that do not exist), and
`app/threat_intelligence.py` (needs an AlienVault OTX key).

## Layout

- `app/threat_detection.py` - `Detector`: forest + calibrated threshold + range guard
- `app/synth.py` - seeded synthetic sessions and attacks
- `app/routes.py`, `app/elasticsearch_client.py` - Flask API, storage
- `experiments/alert_quota.py` - the two experiments behind the table
- `tests/` - detector properties and API tests (run in CI on Python 3.10 and 3.12)
- `docs/index.html` - results page (GitHub Pages)

## License

MIT
