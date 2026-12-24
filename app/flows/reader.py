"""Reads real CICFlowMeter exports, which come in more than one dialect, and says what is wrong with them.

Handles: the CIC-IDS2017 long column names (with stray spaces), the CSE-CIC-IDS2018 short names,
the variant with Flow ID / Src IP / Dst IP columns, header lines repeated inside the file,
infinite and missing values, exact duplicate flows, and files cut off at a spreadsheet's row limit.
"""
from __future__ import annotations

import io
import re
from dataclasses import dataclass, field

import numpy as np
import pandas as pd

# Feature names as CSE-CIC-IDS2018 writes them. "Dst Port" and "Timestamp" are kept for display
# but never used as model features (see docs/cross_day/PREREGISTRATION.md).
FEATURES = [
    "Protocol", "Flow Duration", "Tot Fwd Pkts", "Tot Bwd Pkts", "TotLen Fwd Pkts", "TotLen Bwd Pkts",
    "Fwd Pkt Len Max", "Fwd Pkt Len Min", "Fwd Pkt Len Mean", "Fwd Pkt Len Std", "Bwd Pkt Len Max",
    "Bwd Pkt Len Min", "Bwd Pkt Len Mean", "Bwd Pkt Len Std", "Flow Byts/s", "Flow Pkts/s", "Flow IAT Mean",
    "Flow IAT Std", "Flow IAT Max", "Flow IAT Min", "Fwd IAT Tot", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max",
    "Fwd IAT Min", "Bwd IAT Tot", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min", "Fwd PSH Flags",
    "Bwd PSH Flags", "Fwd URG Flags", "Bwd URG Flags", "Fwd Header Len", "Bwd Header Len", "Fwd Pkts/s",
    "Bwd Pkts/s", "Pkt Len Min", "Pkt Len Max", "Pkt Len Mean", "Pkt Len Std", "Pkt Len Var", "FIN Flag Cnt",
    "SYN Flag Cnt", "RST Flag Cnt", "PSH Flag Cnt", "ACK Flag Cnt", "URG Flag Cnt", "CWE Flag Count",
    "ECE Flag Cnt", "Down/Up Ratio", "Pkt Size Avg", "Fwd Seg Size Avg", "Bwd Seg Size Avg", "Fwd Byts/b Avg",
    "Fwd Pkts/b Avg", "Fwd Blk Rate Avg", "Bwd Byts/b Avg", "Bwd Pkts/b Avg", "Bwd Blk Rate Avg",
    "Subflow Fwd Pkts", "Subflow Fwd Byts", "Subflow Bwd Pkts", "Subflow Bwd Byts", "Init Fwd Win Byts",
    "Init Bwd Win Byts", "Fwd Act Data Pkts", "Fwd Seg Size Min", "Active Mean", "Active Std", "Active Max",
    "Active Min", "Idle Mean", "Idle Std", "Idle Max", "Idle Min",
]
CONTEXT = ["Src IP", "Dst IP", "Dst Port", "Timestamp"]

# CIC-IDS2017 / CICFlowMeter-V3 long names -> 2018 names. Keys are compared after _key().
_ALIASES_2017 = {
    "Destination Port": "Dst Port", "Source IP": "Src IP", "Destination IP": "Dst IP",
    "Total Fwd Packets": "Tot Fwd Pkts", "Total Backward Packets": "Tot Bwd Pkts",
    "Total Length of Fwd Packets": "TotLen Fwd Pkts", "Total Length of Bwd Packets": "TotLen Bwd Pkts",
    "Fwd Packet Length Max": "Fwd Pkt Len Max", "Fwd Packet Length Min": "Fwd Pkt Len Min",
    "Fwd Packet Length Mean": "Fwd Pkt Len Mean", "Fwd Packet Length Std": "Fwd Pkt Len Std",
    "Bwd Packet Length Max": "Bwd Pkt Len Max", "Bwd Packet Length Min": "Bwd Pkt Len Min",
    "Bwd Packet Length Mean": "Bwd Pkt Len Mean", "Bwd Packet Length Std": "Bwd Pkt Len Std",
    "Flow Bytes/s": "Flow Byts/s", "Flow Packets/s": "Flow Pkts/s", "Fwd IAT Total": "Fwd IAT Tot",
    "Bwd IAT Total": "Bwd IAT Tot", "Fwd Header Length": "Fwd Header Len", "Bwd Header Length": "Bwd Header Len",
    "Fwd Packets/s": "Fwd Pkts/s", "Bwd Packets/s": "Bwd Pkts/s", "Min Packet Length": "Pkt Len Min",
    "Max Packet Length": "Pkt Len Max", "Packet Length Mean": "Pkt Len Mean", "Packet Length Std": "Pkt Len Std",
    "Packet Length Variance": "Pkt Len Var", "FIN Flag Count": "FIN Flag Cnt", "SYN Flag Count": "SYN Flag Cnt",
    "RST Flag Count": "RST Flag Cnt", "PSH Flag Count": "PSH Flag Cnt", "ACK Flag Count": "ACK Flag Cnt",
    "URG Flag Count": "URG Flag Cnt", "ECE Flag Count": "ECE Flag Cnt", "Average Packet Size": "Pkt Size Avg",
    "Avg Fwd Segment Size": "Fwd Seg Size Avg", "Avg Bwd Segment Size": "Bwd Seg Size Avg",
    "Fwd Avg Bytes/Bulk": "Fwd Byts/b Avg", "Fwd Avg Packets/Bulk": "Fwd Pkts/b Avg", "Fwd Avg Bulk Rate": "Fwd Blk Rate Avg",
    "Bwd Avg Bytes/Bulk": "Bwd Byts/b Avg", "Bwd Avg Packets/Bulk": "Bwd Pkts/b Avg", "Bwd Avg Bulk Rate": "Bwd Blk Rate Avg",
    "Subflow Fwd Packets": "Subflow Fwd Pkts", "Subflow Fwd Bytes": "Subflow Fwd Byts",
    "Subflow Bwd Packets": "Subflow Bwd Pkts", "Subflow Bwd Bytes": "Subflow Bwd Byts",
    "Init_Win_bytes_forward": "Init Fwd Win Byts", "Init_Win_bytes_backward": "Init Bwd Win Byts",
    "act_data_pkt_fwd": "Fwd Act Data Pkts", "min_seg_size_forward": "Fwd Seg Size Min",
}
SPREADSHEET_LIMITS = {65_535: "old Excel (.xls)", 65_536: "old Excel (.xls)", 1_048_575: "Excel", 1_048_576: "Excel"}


def _key(name: str) -> str:
    return re.sub(r"[^a-z0-9/]", "", str(name).lower())


_CANON = {_key(c): c for c in FEATURES + CONTEXT + ["Label"]}
_CANON.update({_key(k): v for k, v in _ALIASES_2017.items()})


def _open(source) -> io.IOBase:
    """Accepts a path, bytes or a binary stream; unwraps gzip and single-file zip by their magic bytes."""
    if isinstance(source, bytes):
        source = io.BytesIO(source)
    elif isinstance(source, str) or hasattr(source, "__fspath__"):
        source = open(source, "rb")
    head = source.read(4)
    try:  # uploads on Python 3.10 arrive as SpooledTemporaryFile, which has seek() but no seekable()
        source.seek(0)
    except (AttributeError, OSError, io.UnsupportedOperation):
        source = io.BytesIO(head + source.read())
    if head[:2] == b"\x1f\x8b":
        import gzip
        return gzip.GzipFile(fileobj=source)
    if head == b"PK\x03\x04":
        import zipfile
        z = zipfile.ZipFile(source)
        if "xl/workbook.xml" in z.namelist():
            raise ValueError("This is an Excel workbook. Save it as CSV first (and beware: Excel keeps at most 1,048,576 rows).")
        names = [n for n in z.namelist() if n.lower().endswith(".csv")]
        if len(names) != 1:
            raise ValueError(f"The zip file should hold exactly one .csv file; it holds {len(names)}.")
        return z.open(names[0])
    if head[:4] == b"\xd0\xcf\x11\xe0":
        raise ValueError("This looks like an old Excel workbook (.xls). Save it as CSV first (and beware: Excel keeps at most 1,048,576 rows).")
    return source


def _read_table(source, checks: list[dict]) -> pd.DataFrame:
    f = _open(source)
    raw = f.read(65536)
    first = raw.split(b"\n", 1)[0].decode("utf-8", "replace")
    sep = ";" if first.count(";") > first.count(",") else "\t" if first.count("\t") > first.count(",") else ","
    if sep != ",":
        checks.append({"level": "info", "title": "Read with '" + ("tab" if sep == "\t" else sep) + "' as the separator",
                       "detail": "Spreadsheets in some regions save CSV files this way."})
    stream = io.BufferedReader(_Prefixed(raw, f)) if raw else io.BytesIO(b"")
    try:
        return pd.read_csv(stream, sep=sep, low_memory=False, skipinitialspace=True, encoding="utf-8-sig", encoding_errors="replace")
    except pd.errors.EmptyDataError:
        raise ValueError("The file is empty.")
    except Exception as e:  # pandas raises many types for malformed input
        raise ValueError(f"Could not read this as a CSV file: {e}") from e


class _Prefixed(io.RawIOBase):
    """Replays bytes already read for sniffing, then continues with the stream."""
    def __init__(self, prefix: bytes, rest):
        self.prefix, self.rest = prefix, rest
    def readable(self):
        return True
    def readinto(self, b):
        if self.prefix:
            n = min(len(b), len(self.prefix)); b[:n] = self.prefix[:n]; self.prefix = self.prefix[n:]; return n
        data = self.rest.read(len(b)); b[:len(data)] = data; return len(data)


@dataclass
class FlowFile:
    X: np.ndarray                       # model features, float32, one row per kept flow
    context: pd.DataFrame               # Src IP / Dst IP / Dst Port / Timestamp where present
    labels: pd.Series | None            # ground truth if the file has a Label column
    checks: list[dict] = field(default_factory=list)
    counts: dict = field(default_factory=dict)
    dialect: str = "unknown"


def _check(checks: list[dict], level: str, title: str, detail: str) -> None:
    checks.append({"level": level, "title": title, "detail": detail})


def read_flows(source: str | bytes | io.IOBase, *, drop_duplicates: bool = True, medians: dict | None = None) -> FlowFile:
    """Reads one CICFlowMeter CSV. Raises ValueError with a readable message if it is not one."""
    checks: list[dict] = []
    df = _read_table(source, checks)
    rename, unknown = {}, []
    for c in df.columns:
        k = _key(c)
        if k in _CANON:
            rename[c] = _CANON[k]
        elif k:
            unknown.append(str(c).strip())
    # 2017 files repeat "Fwd Header Length" as "Fwd Header Length.1"; keep the first
    df = df.rename(columns=rename)
    df = df.loc[:, ~df.columns.duplicated()]
    present = [f for f in FEATURES if f in df.columns]
    if len(present) < len(FEATURES) // 2:
        raise ValueError(
            f"This does not look like a CICFlowMeter flow export: only {len(present)} of the {len(FEATURES)} expected "
            f"flow columns were found. Export flows with CICFlowMeter (2017 or 2018 column names both work).")
    dialect = "CIC-IDS2017 / CICFlowMeter-V3 names" if any(_key(c) in {_key(k) for k in _ALIASES_2017} for c in rename) else "CSE-CIC-IDS2018 names"
    counts = {"rows_read": int(len(df))}

    if len(df) in SPREADSHEET_LIMITS:
        _check(checks, "warn", f"Possibly truncated at {SPREADSHEET_LIMITS[len(df)]}'s row limit",
               f"The file has exactly {len(df):,} data rows, a spreadsheet's maximum. If it passed through a spreadsheet, later flows are missing. "
               "Seven of the eight public CSE-CIC-IDS2018 day files are cut off this way.")

    header_rows = df[present[0]].astype(str).str.strip().eq(present[0])
    if "Label" in df.columns:
        header_rows |= df["Label"].astype(str).str.strip().eq("Label")
    if header_rows.any():
        _check(checks, "info", "Repeated header lines removed", f"{int(header_rows.sum()):,} lines inside the file repeated the column names.")
        df = df[~header_rows]

    missing = [f for f in FEATURES if f not in df.columns]
    if missing:
        _check(checks, "warn" if len(missing) > 3 else "info", f"{len(missing)} flow column(s) missing",
               f"Filled with the training data's typical value, so these features carry no information: {', '.join(missing[:8])}{' …' if len(missing) > 8 else ''}.")
    if unknown:
        _check(checks, "info", f"{len(unknown)} column(s) not used", ", ".join(unknown[:8]) + (" …" if len(unknown) > 8 else ""))

    num = df[present].copy()
    for c in present:  # only columns that came through as text (repeated headers, stray strings) need converting
        if num[c].dtype == object:
            num[c] = pd.to_numeric(num[c], errors="coerce")
    num = num.astype(np.float64).replace([np.inf, -np.inf], np.nan)
    bad = num.isna().any(axis=1)
    if bad.any():
        _check(checks, "warn" if bad.mean() > 0.05 else "info", "Flows with broken values skipped",
               f"{int(bad.sum()):,} flows ({bad.mean():.1%}) had infinite, missing or non-numeric values, usually a zero-length flow's rate.")
    num, df = num[~bad], df[~bad]
    counts["clean"] = int(len(num))

    if drop_duplicates and len(num):
        dup = num.duplicated()
        if dup.any():
            _check(checks, "warn" if dup.mean() > 0.2 else "info", f"{dup.mean():.0%} of flows are exact duplicates",
                   f"{int(dup.sum()):,} flows repeat another flow's every feature. They are counted once, so a burst of identical flows "
                   "cannot inflate the result. In a train/test split they would leak.")
            num, df = num[~dup], df[~dup]
    counts["analysed"] = int(len(num))
    if not len(num):
        raise ValueError("No usable flows left after removing broken rows and duplicates.")

    for f in missing:
        num[f] = (medians or {}).get(f, 0.0)
    X = num[FEATURES].to_numpy(np.float32)
    context = pd.DataFrame({c: df[c].astype(str).str.strip().values for c in CONTEXT if c in df.columns})
    labels = df["Label"].astype(str).str.strip().reset_index(drop=True) if "Label" in df.columns else None
    if "Src IP" not in context.columns:
        _check(checks, "info", "No source addresses",
               "Without Src IP the page cannot group flows by machine. Volume attacks such as brute force and DoS are clearer per machine than per flow.")
    return FlowFile(X=X, context=context.reset_index(drop=True), labels=labels, checks=checks, counts=counts, dialect=dialect)
