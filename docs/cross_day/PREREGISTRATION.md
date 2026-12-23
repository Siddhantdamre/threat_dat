# Pre-registration: do intrusion detectors that ace the benchmark catch attacks they have not seen?

Written and committed on 24 December 2026, before the data was loaded or any model trained on it.
Results, and every change to this plan, go in `docs/cross_day/RESULTS.md`, each deviation listed.

## Why

Intrusion-detection papers routinely report 99% accuracy on CIC-IDS2017 and CSE-CIC-IDS2018. Those scores come from random train/test splits of the same days. So the test set holds near-copies of training flows, from the same attack scripts, on the same network, in the same hour. This is pitfall P1 (sampling bias) and P4 (data snooping) in Arp et al., "Dos and Don'ts of Machine Learning in Computer Security" (USENIX Security 2022). Engelen et al. (2021) and Liu et al. (2022) also documented labelling and feature-extraction errors in both datasets.

A SOC does not face that test. It faces next week's attack, often a kind it has never labelled. This study measures the gap on real flows and asks which kind of detector survives it.

## Data

CSE-CIC-IDS2018, processed flows (CICFlowMeter), public on AWS. Eight days, each with its own attack family:

| Day | Attacks |
|---|---|
| Wed 14 Feb | FTP and SSH brute force |
| Thu 15 Feb | DoS: GoldenEye, Slowloris |
| Fri 16 Feb | DoS: SlowHTTPTest, Hulk |
| Wed 21 Feb | DDoS: LOIC-UDP, HOIC |
| Thu 22 Feb | Web: brute force, XSS, SQL injection |
| Fri 23 Feb | Web: brute force, XSS, SQL injection |
| Wed 28 Feb | Infiltration |
| Fri 2 Mar | Botnet (Ares) |

**Cleaning, fixed now:**
- Drop rows with missing or infinite values, and repeated header rows.
- Drop exact duplicate rows within a day. Duplicates let a random split put the same flow in train and test.
- Drop `Timestamp` and `Dst Port`. The first identifies the day; the second identifies the attack tool's target service, a shortcut that would not transfer to another network.
- Keep every other numeric flow feature.

**Sampling:** per day, at most 150,000 benign and 30,000 attack flows, uniformly at random with seed 0. This is for compute; it is the same for every method.

## Detectors

1. **Supervised:** random forest, 100 trees, class-balanced, trained on benign and attack flows.
2. **Anomaly (this repo's approach):** isolation forest, 200 trees, trained on benign flows only. Threshold calibrated to 1% false alarms on held-out training-day benign flows. Plus the range guard: flag any flow with a feature outside the calibration window's minimum and maximum.

The supervised model's threshold is also set for 1% false alarms on held-out training-day benign flows. Both detectors face the same alert budget.

## Tests

- **E1, the benchmark test:** pool all eight days, then a random 70/30 split.
- **E2, the honest test (leave one day out):** train on seven days, then test on the eighth, whose attack family is unseen. The exception is the two web days, which share a family. For them, report both a "seen family" result (the other web day stays in training) and an "unseen" result (both web days out).

**Metric:** recall on the test day's attacks at the threshold fixed above, and the false-alarm rate on that day's benign flows.

## Predictions (committed before running)

| # | Prediction | Fails if |
|---|---|---|
| P1 | E1: the random forest catches ≥ 98% of attacks at ≤ 1% false alarms | recall < 0.98 |
| P2 | E2: the random forest's recall on an unseen family, median over the held-out days, is ≤ 50% | median > 0.5 |
| P3 | E2: with the other web day in training, the random forest still catches ≥ 80% of web attacks on the held-out web day | < 0.8 |
| P4 | E2: on at least half of the held-out days, benign false alarms exceed the 1% target, because benign traffic drifts between days | fewer than half |
| P5 | E2: on unseen families, the anomaly detector's median recall is at least the random forest's | lower |
| P6 | E2: the anomaly detector's false alarms stay ≤ 2% on at least 6 of the 8 held-out days | fewer than 6 |
| P7 | Infiltration is near-invisible in flow statistics: recall < 20% for both detectors | either ≥ 0.2 |

A failed prediction is reported as failed and never rewritten.

## Limits known in advance

- Both datasets were generated in a testbed with scripted users. Real benign traffic is messier.
- The labelling issues reported by Engelen et al. and Liu et al. affect the 2017 set most. Some may remain in 2018; we do not relabel.
- One network only. A second network would be the stronger test; this study tests across days and attack families, not across organisations.
