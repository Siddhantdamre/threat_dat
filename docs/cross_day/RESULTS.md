# Results: intrusion detectors that ace the benchmark miss attacks they have not seen

Pre-registration: [`PREREGISTRATION.md`](PREREGISTRATION.md), committed in `8195f89` before the data was loaded. Code: [`experiments/cross_day.py`](../../experiments/cross_day.py). Raw numbers: [`results.json`](results.json); log: [`run-log.txt`](run-log.txt).

## In one paragraph

On real CSE-CIC-IDS2018 flows, a random forest catches 99.6–100% of five of the eight attack families when all days are shuffled together, as papers on this dataset report. Then hold out one day, so the detector meets an attack family it has never been trained on. It catches a median of **2.4%** of those attacks, at the same 1% false-alarm budget. The anomaly detector this repo started with, trained on benign traffic only, is no rescue: median **1.8%**. The exception is web attacks, where it catches 34–51% while the random forest catches 4–5%. **Three of seven predictions held.**

## What the data looked like

- **Seven of the eight daily files are cut off at exactly 1,048,575 rows,** Excel's row limit. The published CSVs appear to have passed through a spreadsheet; whatever came after that row is missing.
- **Between 20% and 47% of each day's flows are exact duplicates** once the timestamp and destination port are removed. FTP brute force shrinks from about 193,000 flows to 53 distinct ones; DoS SlowHTTPTest to 55. In a random split, those copies land in both train and test.
- **The web days are tiny:** 341 and 543 distinct attack flows against about 830,000 benign.

| Day | Distinct flows after cleaning | Attack flows | Sampled |
|---|---:|---:|---|
| 14 Feb, brute force | 619,346 | 94,101 | 150k benign + 30k attack |
| 15 Feb, DoS | 794,812 | 51,314 | same |
| 16 Feb, DoS | 591,873 | 145,254 | same |
| 21 Feb, DDoS | 561,396 | 200,591 | same |
| 22 Feb, web | 830,224 | 341 | 150k + 341 |
| 23 Feb, web | 829,409 | 543 | 150k + 543 |
| 28 Feb, infiltration | 458,133 | 56,449 | 150k + 30k |
| 2 Mar, botnet | 771,587 | 144,535 | same |

## E1: the benchmark test (all days shuffled, 70/30)

Recall at a threshold set for 1% false alarms on training benign flows:

| Day | Random forest | Anomaly detector |
|---|---:|---:|
| 14 Feb, brute force | 100.0% | 0.0% |
| 15 Feb, DoS | 99.9% | 9.6% |
| 16 Feb, DoS | 100.0% | 0.0% |
| 21 Feb, DDoS | 99.8% | 1.0% |
| 22 Feb, web | 83.1% | 36.0% |
| 23 Feb, web | 75.5% | 47.9% |
| 28 Feb, infiltration | 9.3% | 1.3% |
| 2 Mar, botnet | 99.6% | 0.0% |
| **All** | **84.7%** | **2.2%** |

The overall figure is dragged down by infiltration. Its "attack" label covers a compromised host's traffic, much of which is ordinary browsing, a known labelling problem with this family. Without it, the random forest looks like the solved problem papers describe.

## E2: the honest test (leave one day out)

| Held-out day | Family in training? | Random forest: caught / false alarms | Anomaly: caught / false alarms |
|---|---|---|---|
| 14 Feb, brute force | no | 0.0% / 0.44% | 0.0% / 1.13% |
| 15 Feb, DoS | no (but 16 Feb DoS is) | 0.6% / 0.61% | 9.0% / 1.47% |
| 16 Feb, DoS | no (but 15 Feb DoS is) | 26.1% / 0.02% | 0.0% / 0.00% |
| 21 Feb, DDoS | no | 0.1% / 0.00% | 0.9% / 0.09% |
| 28 Feb, infiltration | no | 5.1% / 3.99% | 2.7% / 2.73% |
| 2 Mar, botnet | no | 0.3% / 0.92% | 0.0% / 1.24% |
| 22 Feb, web | no (both web days out) | 4.7% / 0.33% | 33.7% / 1.26% |
| 23 Feb, web | no (both web days out) | 4.2% / 0.33% | 50.6% / 1.39% |
| 22 Feb, web | yes (23 Feb in training) | 76.5% / 0.31% | 31.1% / 1.23% |
| 23 Feb, web | yes (22 Feb in training) | 56.0% / 0.32% | 50.6% / 1.31% |
| **Median, unseen family** | | **2.4%** | **1.8%** |

Even the two DoS days, both HTTP denial of service, barely transfer to each other: 0.6% and 26.1%. Different tools produce different flow statistics, and the forest learns the tool, not the attack.

## Pre-registered predictions

| # | Prediction | Result | Verdict |
|---|---|---|---|
| P1 | E1: random forest ≥ 98% at ≤ 1% false alarms | 84.7% overall | **failed** |
| P2 | E2: random forest median ≤ 50% on unseen families | 2.4% | held |
| P3 | E2: ≥ 80% on a web day with the other web day in training | 76.5% and 56.0% | **failed** |
| P4 | E2: benign false alarms above 1% on at least half the held-out days | 1 of 8 days | **failed** |
| P5 | E2: anomaly median ≥ random forest median on unseen families | 1.8% vs 2.4% | **failed** |
| P6 | E2: anomaly false alarms ≤ 2% on at least 6 of 8 days | 7 of 8 | held |
| P7 | Infiltration recall < 20% for both | 5.1% and 2.7% (E2); 9.3% and 1.3% (E1) | held |

**Three of seven held.** What I got wrong:
- **P1:** I expected the benchmark split to look perfect. Five families did; infiltration pulled the total to 84.7%. Removing duplicates and the port shortcut did not hurt the five easy families at all, so the benchmark's high score comes from scripted attacks being very regular, not from duplicate leakage.
- **P3:** I expected a seen family to carry over. With 341–543 attack flows, the web days are too small for that.
- **P4:** I expected benign drift to blow the alert budget. The opposite happened: the forest raised fewer alarms on new days than on training days. It is conservative on unfamiliar traffic, which is part of why it misses unfamiliar attacks.
- **P5:** I expected the benign-only detector to generalise better. Overall it does not: per-flow brute force, DoS and botnet traffic looks statistically normal. It only wins on web attacks.

## What this means

1. **Report the leave-one-day-out number, not the shuffled one.** On this dataset the shuffled split says "solved", and the honest split says a new attack tool gets through about 98% of the time.
2. **Per-flow statistics are the wrong unit for volume attacks.** One brute-force or DoS flow looks like one normal flow; the attack is in the count and the rate per source. The processed CSVs drop the source address, so this study could not aggregate per host. That is the next experiment, on the raw PCAP-derived files.
3. **A benign-only model is not a free lunch, but it is not useless either.** It is the only detector here that caught an unseen web attack. A practical stack pairs a supervised model for known families with an anomaly model for application-layer novelty, and evaluates both leave-one-family-out.

## Limits

- **One network.** Leaving out days tests new attack families, not a new organisation.
- **Sampling.** Each day is capped at 150,000 benign and 30,000 attack flows, the same for every method.
- **Truncated files.** Seven of eight days are cut at 1,048,575 rows, so some attacks late in a day are absent. This affects which flows exist, not the comparison between methods.
- **No relabelling.** The infiltration labels in particular are known to be noisy, and I did not correct them.
- **Not tuned.** Default hyperparameters for both models, fixed before the run. A tuned or deep model may do better on the shuffled split; the pre-registered claim is about the gap, which tuning on training days cannot see.

## References

- Arp, D. et al. (2022). Dos and Don'ts of Machine Learning in Computer Security. *USENIX Security*.
- Engelen, G., Rimmer, V. and Joosen, W. (2021). Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case Study. *IEEE Security and Privacy Workshops*.
- Liu, L., Engelen, G., Lynar, T., Essam, D. and Joosen, W. (2022). Error Prevalence in NIDS datasets: A Case Study on CIC-IDS-2017 and CSE-CIC-IDS-2018. *IEEE CNS*.
- Sharafaldin, I., Lashkari, A. H. and Ghorbani, A. A. (2018). Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization. *ICISSP*.
