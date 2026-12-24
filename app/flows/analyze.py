"""Turns a flow file into verdicts an analyst can act on, and says what the verdicts cannot see."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from .reader import FEATURES, FlowFile, read_flows

MODEL = Path(__file__).resolve().parents[2] / "models" / "flows.joblib"
SHOW = 200  # flagged flows listed in the response; the counts cover all of them


class ModelMissing(RuntimeError):
    pass


@lru_cache(maxsize=1)
def load_model(path: str = str(MODEL)) -> dict:
    if not Path(path).exists():
        raise ModelMissing("The flow models are not trained yet. Run: python -m app.flows.train (needs data/cic2018/, see README).")
    import sklearn
    try:
        m = joblib.load(path)
    except Exception as e:  # a model pickled by a different scikit-learn often fails to load
        raise ModelMissing(f"The saved flow models could not be loaded ({type(e).__name__}). They were saved with "
                           f"scikit-learn {_saved_version(path)}; you have {sklearn.__version__}. Install that version, "
                           "or retrain with: python -m app.flows.train") from e
    m["version_note"] = None if m.get("sklearn") in (None, sklearn.__version__) else (
        f"Models saved with scikit-learn {m['sklearn']}, running {sklearn.__version__}; scores may differ slightly.")
    return m


def _saved_version(path: str) -> str:
    return "1.9.1 (see requirements.txt)"


def _fmt(v: float) -> str:
    return f"{v:,.0f}" if abs(v) >= 100 else f"{v:,.2f}".rstrip("0").rstrip(".")


def thresholds(m: dict, budget: float) -> tuple[float, float]:
    """Splits an alert budget (share of normal flows flagged) evenly between the two detectors."""
    budget = float(np.clip(budget, 0.0005, 0.2))
    q = 1 - budget / 2
    if "Q" not in m:
        return m["known_thr"], m["unusual_thr"]
    return float(np.interp(q, m["Q"], m["known_q"])), float(np.interp(max(q, 0), m["Q"], m["unusual_q"]))


def verdicts(m: dict, X: np.ndarray, budget: float = 0.01) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """Per flow: verdict ('known' | 'unusual' | 'normal'), attack type name, confidence, and why (for unusual)."""
    known_thr, unusual_thr = thresholds(m, budget)
    # Parallel trees only pay off on big files; on a few thousand flows the worker start-up dominates.
    m["rf"].n_jobs = m["iso"].n_jobs = 1 if len(X) < 50_000 else 4
    proba = m["rf"].predict_proba(X)
    classes = np.array(m["rf"].classes_)
    benign = list(classes).index("Benign")
    attack_score = 1 - proba[:, benign]
    p = proba.copy(); p[:, benign] = -1
    best = classes[p.argmax(axis=1)]
    known = attack_score > known_thr
    out_lo, out_hi = X < m["lo"], X > m["hi"]
    outside = (out_lo | out_hi).any(axis=1)
    unusual = (~known) & (outside | (-m["iso"].score_samples(X) > unusual_thr))
    verdict = np.where(known, "known", np.where(unusual, "unusual", "normal"))
    why = np.full(len(X), "", dtype=object)
    for i in np.flatnonzero(unusual & outside):  # name the feature furthest outside what training traffic ever showed
        j = int(np.argmax(np.where(out_hi[i], X[i] / np.maximum(m["hi"], 1e-9), np.where(out_lo[i], m["lo"] / np.maximum(X[i], 1e-9), 0))))
        side = "above" if out_hi[i, j] else "below"
        why[i] = f"{FEATURES[j]} = {_fmt(float(X[i, j]))}, {side} anything in training ({_fmt(float(m['hi'][j] if side == 'above' else m['lo'][j]))})"
    why[unusual & ~outside] = "unusual combination of values"
    return verdict, np.where(known, best, ""), attack_score, why


def analyse(ff: FlowFile, m: dict | None = None, budget: float = 0.01) -> dict:
    m = m or load_model()
    v, fam, score, why = verdicts(m, ff.X, budget)
    n = len(v)
    res: dict = {
        "file": {"dialect": ff.dialect, **ff.counts},
        "checks": ff.checks + ([{"level": "warn", "title": "Model version differs", "detail": m["version_note"]}] if m.get("version_note") else []),
        "model": {"trained_on": m["trained_on"], "alert_budget": budget, "expected_false_alarms": round(budget * len(ff.X) + m.get("guard_rate", 0) * len(ff.X)), "known_types": m["families"], "honest": m.get("honest", {})},
        "summary": {"flows": n, "known": int((v == "known").sum()), "unusual": int((v == "unusual").sum()), "normal": int((v == "normal").sum())},
    }
    types = pd.Series(fam[v == "known"]).value_counts()
    res["by_type"] = [{"type": t, "flows": int(c)} for t, c in types.items()]

    ctx = ff.context
    if "Src IP" in ctx.columns:
        d = pd.DataFrame({"src": ctx["Src IP"], "v": v, "fam": fam})
        g = d.groupby("src")
        per = pd.DataFrame({"flows": g.size(), "known": g["v"].apply(lambda s: int((s == "known").sum())), "unusual": g["v"].apply(lambda s: int((s == "unusual").sum()))})
        per["flagged_share"] = (per["known"] + per["unusual"]) / per["flows"]
        per["top_type"] = g["fam"].agg(lambda s: s[s != ""].mode().iat[0] if (s != "").any() else "")
        per = per[(per["known"] + per["unusual"]) > 0].sort_values(["known", "unusual"], ascending=False).head(50)
        res["by_source"] = [{"src": s, **{k: (r[k] if k == "top_type" else float(r[k]) if k == "flagged_share" else int(r[k])) for k in ["flows", "known", "unusual", "flagged_share", "top_type"]}} for s, r in per.iterrows()]

    flagged = np.flatnonzero(v != "normal")
    order = flagged[np.argsort(-score[flagged])][:SHOW]
    rows = []
    for i in order:
        row = {"verdict": str(v[i]), "type": str(fam[i]), "score": round(float(score[i]), 3), "why": why[i],
               "duration_ms": round(float(ff.X[i, FEATURES.index("Flow Duration")]) / 1000, 1),
               "fwd_pkts": int(ff.X[i, FEATURES.index("Tot Fwd Pkts")]), "bwd_pkts": int(ff.X[i, FEATURES.index("Tot Bwd Pkts")])}
        for c in ("Src IP", "Dst IP", "Dst Port", "Timestamp"):
            if c in ctx.columns:
                row[c] = ctx[c].iat[i]
        if ff.labels is not None:
            row["label"] = ff.labels.iat[i]
        rows.append(row)
    res["flagged"] = rows

    if ff.labels is not None:
        from .train import family
        truth = ff.labels.map(family).to_numpy()
        attack = truth != "Benign"
        flag = v != "normal"
        per_type = []
        for t in sorted(set(truth[attack])):
            sel = truth == t
            per_type.append({"type": t, "flows": int(sel.sum()), "caught": float(flag[sel].mean()),
                             "named_right": float((fam[sel] == t).mean()), "seen_in_training": t in m["families"]})
        res["evaluation"] = {"attacks": int(attack.sum()), "benign": int((~attack).sum()),
                             "caught": float(flag[attack].mean()) if attack.any() else None,
                             "false_alarms": float(flag[~attack].mean()) if (~attack).any() else None, "by_type": per_type}
    return res


def analyse_file(source, budget: float = 0.01) -> dict:
    m = load_model()
    return analyse(read_flows(source, medians=m["medians"]), m, budget)
