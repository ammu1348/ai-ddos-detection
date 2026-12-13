"""
Labelled replay for Aegis AI Overwatch.

Why this exists
---------------
On Render free the trained model and the full dataset are not deployed,
so the dashboard cannot capture or classify live traffic there. Instead
of inventing random traffic, replay mode cycles through a fixed set of
*labelled* flow samples, one row every few seconds, with timestamps
advancing. Every number on the dashboard (traffic, incidents, stats,
summary, prediction counts) is derived from the same replay window, so
the panels always agree with each other.

Honesty about the bundled data
------------------------------
``data/replay_samples.json`` is a small SYNTHETIC sample set built from
documented feature ranges (see its ``metadata`` block). It is not
captured traffic and not rows from the training dataset, and the stored
``attack_probability`` values are illustrative scores bundled with the
samples, not live model inference.

Using real test rows instead
----------------------------
Drop a CSV at ``data/replay_samples.csv`` and it is used automatically
(no code change). Expected columns (aliases in brackets also work):

    label [Label, attack_label, y]              BENIGN / ATTACK / attack name
    attack_type [Attack Type]                   optional
    source_ip [Source IP, src_ip]
    source_port [Source Port, src_port]
    destination_ip [Destination IP, dst_ip]
    destination_port [Destination Port, dst_port]
    protocol [Protocol]                         TCP/UDP or 6/17/1
    packet_count [Total Fwd Packets, packets]
    byte_count [Total Length of Fwd Packets, bytes]
    duration_s [Flow Duration]                  seconds (microseconds if > 10000)
    attack_probability [probability, score]     optional, from the model

So a small slice of the real ``X_test`` export (plus its label column,
and ideally a probability column scored by the trained model) can be
replayed as-is. If no probability column is present, a transparent
label-derived placeholder (0.95 attack / 0.05 benign) is used and each
row is flagged ``probability_source="label-derived placeholder"``.
"""

import csv
import json
import os
from datetime import datetime, timedelta

BUNDLED_JSON = os.path.join("data", "replay_samples.json")
USER_CSV = os.path.join("data", "replay_samples.csv")

_PROTOCOL_NUMBERS = {"6": "TCP", "17": "UDP", "1": "ICMP"}

_ALIASES = {
    "label": ("label", "attack_label", "y", "class"),
    "attack_type": ("attack_type", "attack type", "type"),
    "source_ip": ("source_ip", "source ip", "src_ip", "src ip"),
    "source_port": ("source_port", "source port", "src_port"),
    "destination_ip": ("destination_ip", "destination ip", "dst_ip", "dst ip"),
    "destination_port": ("destination_port", "destination port", "dst_port"),
    "protocol": ("protocol",),
    "packet_count": ("packet_count", "total fwd packets", "packets",
                     "total packets", "fwd packets"),
    "byte_count": ("byte_count", "total length of fwd packets", "bytes",
                   "total bytes", "flow bytes"),
    "duration_s": ("duration_s", "flow duration", "duration"),
    "attack_probability": ("attack_probability", "probability", "score",
                           "attack probability"),
}


def _pick(row, field):
    """Case-insensitive alias lookup in a CSV row dict."""
    lowered = {str(k).strip().lower(): v for k, v in row.items()}
    for alias in _ALIASES[field]:
        if alias in lowered and str(lowered[alias]).strip() != "":
            return lowered[alias]
    return None


def _as_float(value, default=0.0):
    try:
        return float(str(value).replace(",", "").strip())
    except (TypeError, ValueError):
        return default


def _as_int(value, default=0):
    return int(_as_float(value, default))


def normalize_label(raw_label, raw_attack_type=None):
    """Return (label, attack_type); label is BENIGN or ATTACK."""
    text = str(raw_label or "").strip()
    upper = text.upper()
    if upper in ("BENIGN", "NORMAL", "0", "0.0", ""):
        return "BENIGN", (str(raw_attack_type).strip() if raw_attack_type else "Normal")
    attack_type = str(raw_attack_type).strip() if raw_attack_type else ""
    if not attack_type:
        # A specific label like "SYN Flood" is itself the attack type;
        # generic labels get the generic name.
        attack_type = text if upper not in ("ATTACK", "DDOS", "1", "1.0") else "DDoS"
    return "ATTACK", attack_type


def normalize_protocol(raw):
    text = str(raw or "").strip().upper()
    return _PROTOCOL_NUMBERS.get(text, text or "TCP")


def _finish_row(row):
    """Fill derived fields and the ML prediction from the stored score."""
    duration = row["duration_s"] or 1.0
    row["packets_per_sec"] = round(row["packet_count"] / duration, 2)
    row["bytes_per_sec"] = round(row["byte_count"] / duration, 2)
    row["avg_packet_size"] = round(
        row["byte_count"] / row["packet_count"], 1) if row["packet_count"] else 0.0
    row["ml_prediction"] = "ATTACK" if row["attack_probability"] >= 0.5 else "BENIGN"
    return row


def _row_from_csv(raw, index):
    label, attack_type = normalize_label(_pick(raw, "label"),
                                         _pick(raw, "attack_type"))
    probability_raw = _pick(raw, "attack_probability")
    if probability_raw is None:
        probability = 0.95 if label == "ATTACK" else 0.05
        probability_source = "label-derived placeholder (no model score in CSV)"
    else:
        probability = min(1.0, max(0.0, _as_float(probability_raw)))
        probability_source = "stored score from CSV"
    duration = _as_float(_pick(raw, "duration_s"), 1.0)
    if duration > 10000:  # CICFlowMeter exports Flow Duration in microseconds
        duration = duration / 1_000_000.0
    return _finish_row({
        "sample_id": f"CSV{index:03d}",
        "label": label,
        "attack_type": attack_type,
        "protocol": normalize_protocol(_pick(raw, "protocol")),
        "source_ip": str(_pick(raw, "source_ip") or "UNKNOWN").strip(),
        "source_port": _as_int(_pick(raw, "source_port")),
        "destination_ip": str(_pick(raw, "destination_ip") or "UNKNOWN").strip(),
        "destination_port": _as_int(_pick(raw, "destination_port")),
        "packet_count": _as_int(_pick(raw, "packet_count")),
        "byte_count": _as_int(_pick(raw, "byte_count")),
        "duration_s": round(duration, 4),
        "attack_probability": round(probability, 4),
        "probability_source": probability_source,
    })


def load_replay_samples(base_dir):
    """
    Return (rows, source_info).

    data/replay_samples.csv (user's real test rows) wins over the
    bundled synthetic data/replay_samples.json.
    """
    csv_path = os.path.join(base_dir, USER_CSV)
    if os.path.exists(csv_path):
        with open(csv_path, newline="", encoding="utf-8-sig") as handle:
            rows = [_row_from_csv(raw, i + 1)
                    for i, raw in enumerate(csv.DictReader(handle))]
        rows = [r for r in rows if r["packet_count"] or r["byte_count"]
                or r["source_ip"] != "UNKNOWN"]
        if rows:
            return rows, {
                "source": "csv",
                "source_label": "data/replay_samples.csv (user-supplied labelled rows)",
                "bundled_synthetic": False,
            }
        print("Replay CSV present but empty/unusable; using bundled samples.")

    json_path = os.path.join(base_dir, BUNDLED_JSON)
    with open(json_path, encoding="utf-8") as handle:
        payload = json.load(handle)
    rows = []
    for sample in payload["samples"]:
        row = dict(sample)
        row["probability_source"] = "bundled synthetic sample score"
        rows.append(_finish_row(row))
    return rows, {
        "source": "bundled",
        "source_label": "bundled synthetic labelled sample set "
                        "(not captured traffic)",
        "bundled_synthetic": True,
    }


class ReplayEngine:
    """
    Cycles labelled rows at a fixed interval.

    Position is a pure function of elapsed time, so every API call in
    the same interval bucket sees the identical snapshot and the
    dashboard panels cannot disagree with each other.
    """

    def __init__(self, rows, source_info, interval_seconds=3.0,
                 window_size=120, start_time=None):
        if not rows:
            raise ValueError("ReplayEngine needs at least one sample row.")
        self.rows = rows
        self.source_info = source_info
        self.interval = max(0.5, float(interval_seconds))
        self.window_size = max(1, int(window_size))
        # Warm start: replay is already in progress at boot, so the
        # first dashboard load shows a full window ending "now"
        # instead of a single row.
        self.start_time = start_time or (
            datetime.now()
            - timedelta(seconds=(self.window_size - 1) * self.interval))

    def position(self, now=None):
        """(steps elapsed, replay clock) for a moment in time."""
        now = now or datetime.now()
        elapsed = max(0.0, (now - self.start_time).total_seconds())
        steps = int(elapsed // self.interval)
        clock = self.start_time + timedelta(seconds=steps * self.interval)
        return steps, clock

    def window(self, now=None):
        """
        Latest replayed rows, oldest first, each with its replay
        timestamp. Rows cycle when the dataset is exhausted.
        """
        steps, clock = self.position(now)
        total_replayed = steps + 1
        count = min(self.window_size, total_replayed)
        flows = []
        for offset in range(count):
            replay_index = total_replayed - count + offset
            row = dict(self.rows[replay_index % len(self.rows)])
            row["replay_index"] = replay_index
            row["cycle"] = replay_index // len(self.rows) + 1
            row["timestamp"] = (
                clock - timedelta(seconds=(count - 1 - offset) * self.interval)
            ).strftime("%Y-%m-%d %H:%M:%S")
            row["demo"] = True
            row["replay"] = True
            flows.append(row)
        meta = {
            "mode": "replay",
            "demo": True,
            "replay": True,
            "replay_source": self.source_info["source"],
            "replay_source_label": self.source_info["source_label"],
            "bundled_synthetic": self.source_info["bundled_synthetic"],
            "dataset_rows": len(self.rows),
            "window_rows": count,
            "replay_position": total_replayed % len(self.rows) or len(self.rows),
            "cycle": (total_replayed - 1) // len(self.rows) + 1,
            "total_replayed": total_replayed,
            "interval_seconds": self.interval,
            "note": "Replay of labelled test samples - not live capture. "
                    "The trained model runs locally.",
        }
        return flows, meta
