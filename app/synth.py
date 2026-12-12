"""Seeded synthetic session logs with labelled attacks.

There is no real log data in this repo, so every number it reports comes from
this generator. Each row is one session:

    failed_logins, log_bytes_out, distinct_ports, log_duration, hour_sin, hour_cos

Hour is encoded on the circle so 23:00 and 01:00 are neighbours.
"""
from __future__ import annotations

import numpy as np

FEATURES = ["failed_logins", "log_bytes_out", "distinct_ports", "log_duration", "hour_sin", "hour_cos"]
ATTACKS = ["spray", "scan", "exfil", "slow_exfil"]


def _hours(rng: np.random.Generator, n: int, night: bool) -> np.ndarray:
    centre, spread = (2.0, 1.5) if night else (13.0, 3.0)
    return np.mod(rng.normal(centre, spread, n), 24.0)


def _rows(failed, log_bytes, ports, log_dur, hours) -> np.ndarray:
    angle = 2 * np.pi * hours / 24.0
    return np.column_stack([failed, log_bytes, ports, log_dur, np.sin(angle), np.cos(angle)]).astype(float)


def benign(rng: np.random.Generator, n: int) -> np.ndarray:
    return _rows(
        rng.poisson(0.2, n),
        rng.normal(8.0, 1.0, n),
        rng.poisson(3.0, n) + 1,
        rng.normal(4.0, 1.0, n),
        _hours(rng, n, night=False),  # benign sessions cluster around office hours
    )


def attack(rng: np.random.Generator, kind: str, n: int) -> np.ndarray:
    if kind == "spray":  # password spraying: many failures, short sessions
        return _rows(rng.poisson(12, n) + 3, rng.normal(7.0, 0.8, n), rng.poisson(2.0, n) + 1,
                     rng.normal(1.5, 0.5, n), _hours(rng, n, night=False))
    if kind == "scan":  # port scan: many ports, little data
        return _rows(rng.poisson(0.2, n), rng.normal(6.0, 0.7, n), rng.integers(40, 800, n),
                     rng.normal(3.0, 0.8, n), _hours(rng, n, night=False))
    if kind == "exfil":  # bulk exfiltration at night
        return _rows(rng.poisson(0.2, n), rng.normal(12.0, 0.8, n), rng.poisson(3.0, n) + 1,
                     rng.normal(5.0, 1.0, n), _hours(rng, n, night=True))
    if kind == "slow_exfil":  # low-and-slow: modestly more data, at night
        return _rows(rng.poisson(0.2, n), rng.normal(9.8, 0.6, n), rng.poisson(3.0, n) + 1,
                     rng.normal(4.5, 1.0, n), _hours(rng, n, night=True))
    raise ValueError(f"unknown attack kind {kind!r}")


def day(rng: np.random.Generator, n: int, prevalence: float, kinds=ATTACKS):
    """One day of n sessions; a `prevalence` share are attacks split evenly over `kinds`.

    Returns (X, labels) where labels holds "benign" or the attack kind.
    """
    n_attack = int(round(n * prevalence))
    per_kind = np.full(len(kinds), n_attack // len(kinds))
    per_kind[: n_attack % len(kinds)] += 1
    parts = [benign(rng, n - n_attack)]
    labels = ["benign"] * (n - n_attack)
    for kind, k in zip(kinds, per_kind):
        if k:
            parts.append(attack(rng, kind, int(k)))
            labels += [kind] * int(k)
    X = np.vstack(parts)
    labels = np.array(labels)
    order = rng.permutation(len(labels))
    return X[order], labels[order]
