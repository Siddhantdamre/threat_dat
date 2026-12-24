# threat_dat

Isolation Forest anomaly detection for security logs, a Flask API around it, and
two measured failure modes that matter more than the model choice.

## Flow triage: upload real traffic, get verdicts you can act on

```
pip install -r requirements.txt
python run.py            # then open http://127.0.0.1:5000
```

Upload a CICFlowMeter flow export (CSV, gzip or zip; CSE-CIC-IDS2018 or CIC-IDS2017 column names; up to 500 MB). Each flow gets one of three verdicts:

- **Known attack type**: a random forest names one of 13 attack types it was trained on.
- **Unusual**: a benign-only isolation forest plus a range guard flags traffic unlike anything in training, and says which value was out of range.
- **Normal**: neither fired. The page says plainly that this means "not like what we know", not "safe", because on attack types it had never seen the known-attack detector caught a median of 2.4% (see below).

Before scoring, the page checks the file itself: rows cut off at a spreadsheet's limit, duplicate flows, broken values, repeated header lines, missing columns, semicolon separators and Excel workbooks. You choose the alert budget (0.1% to 5% of normal flows flagged), and if the file has a `Label` column the page scores itself against it. With source addresses it also groups flagged flows by machine. Flagged flows download as CSV.

**Measured on the built-in sample** (3,100 real flows from three days, 741 attacks of six types, held out of training):

| Alert budget | Attacks caught | Benign flows flagged |
|---:|---:|---:|
| 0.1% | 59.5% | 0.24% |
| 1% | 80.4% | 1.17% |
| 5% | 94.2% | 6.4% |

The same sample scored 98.2% before it was held out of training, so a self-score on training flows overstates recall by about 18 points; the page warns about this. SQL injection (57%) and web login brute force (68%) are the weakest types. A full day file (1,048,575 rows) takes about a minute.

The models (`models/flows.joblib`, 13 MB, saved with scikit-learn 1.9.1) are committed. To retrain from the eight public day files: `python -m app.flows.train` (about 6 minutes; the download links are in `experiments/cross_day.py`).

## Real traffic: the benchmark score does not survive a new attack

On real CSE-CIC-IDS2018 flows, a random forest catches 99.6–100% of five attack families when all days are shuffled together, as papers on this dataset report. Hold out one day, so the attack family is new to it, and it catches a **median of 2.4%** at the same 1% false-alarm budget. The benign-only anomaly detector does no better overall (1.8%), but it is the only one that catches unseen web attacks (34–51%, against 4–5%).

The study was pre-registered (`8195f89`), and three of its seven predictions held. It also found that seven of the eight published daily files are cut off at exactly 1,048,575 rows, Excel's row limit, and that 20–47% of each day's flows are exact duplicates. Full write-up: [`docs/cross_day/RESULTS.md`](docs/cross_day/RESULTS.md).

| Test | Random forest | Anomaly detector |
|---|---:|---:|
| All days shuffled (benchmark) | 84.7% (99.6–100% on 5 of 8 families) | 2.2% |
| New attack family (leave one day out), median | **2.4%** | **1.8%** |
| New web attacks | 4–5% | 34–51% |

## Synthetic logs: two failure modes in the original detector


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
# real traffic: put the 8 CSE-CIC-IDS2018 day files in data/cic2018/ (see docs/cross_day), then
python experiments/cross_day.py            # ~10 min, writes docs/cross_day/results.json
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
