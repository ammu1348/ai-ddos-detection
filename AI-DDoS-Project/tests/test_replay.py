"""Tests for labelled replay mode. Run from AI-DDoS-Project/:  pytest tests/ -q"""
import os
import sys
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["DEMO_MODE"] = "1"  # replay on, before importing app

from src.replay import ReplayEngine, load_replay_samples  # noqa: E402

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_bundled_samples_are_labelled_and_honest():
    rows, source = load_replay_samples(BASE_DIR)
    assert source["source"] == "bundled"
    assert source["bundled_synthetic"] is True
    assert len(rows) == 120
    assert sum(1 for r in rows if r["label"] == "BENIGN") == 66
    assert sum(1 for r in rows if r["label"] == "ATTACK") == 54
    assert {r["attack_type"] for r in rows if r["label"] == "ATTACK"} == {
        "SYN Flood", "UDP Flood", "HTTP Flood", "Slowloris"}
    for row in rows:
        assert 0.0 <= row["attack_probability"] <= 1.0
        assert row["ml_prediction"] in ("ATTACK", "BENIGN")
        assert row["probability_source"] == "bundled synthetic sample score"
    # Label and prediction must not always agree (borderline rows exist).
    assert any(r["label"] == "ATTACK" and r["ml_prediction"] == "BENIGN"
               for r in rows)


def test_csv_override_with_cic_style_columns(tmp_path):
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "replay_samples.csv").write_text(
        "Label,Source IP,Source Port,Destination IP,Destination Port,"
        "Protocol,Total Fwd Packets,Total Length of Fwd Packets,Flow Duration\n"
        "BENIGN,10.0.0.5,12345,150.171.22.11,443,6,40,30000,4000000\n"
        "SYN Flood,10.0.0.9,22222,150.171.22.11,80,6,3000,160000,2000000\n",
        encoding="utf-8")
    rows, source = load_replay_samples(str(tmp_path))
    assert source["source"] == "csv"
    assert source["bundled_synthetic"] is False
    assert [r["label"] for r in rows] == ["BENIGN", "ATTACK"]
    assert rows[1]["attack_type"] == "SYN Flood"
    assert rows[0]["protocol"] == "TCP"          # 6 -> TCP
    assert rows[0]["duration_s"] == 4.0          # microseconds -> seconds
    # No probability column: transparent label-derived placeholder.
    assert rows[1]["attack_probability"] == 0.95
    assert "label-derived placeholder" in rows[1]["probability_source"]


def test_engine_cycles_and_timestamps_advance():
    rows, source = load_replay_samples(BASE_DIR)
    start = datetime(2026, 12, 13, 19, 0, 0)
    engine = ReplayEngine(rows, source, interval_seconds=3,
                          window_size=120, start_time=start)
    flows_a, meta_a = engine.window(now=start + timedelta(seconds=357))
    flows_b, meta_b = engine.window(now=start + timedelta(seconds=360))
    assert len(flows_a) == 120                      # full window
    assert meta_b["total_replayed"] == meta_a["total_replayed"] + 1
    assert flows_b[-1]["timestamp"] > flows_a[-1]["timestamp"]
    assert flows_b[-1]["replay_index"] == flows_a[-1]["replay_index"] + 1
    # Same interval bucket -> identical snapshot (panels cannot disagree).
    flows_c, _ = engine.window(now=start + timedelta(seconds=361))
    assert [f["sample_id"] for f in flows_c] == [f["sample_id"] for f in flows_b]
    assert [f["timestamp"] for f in flows_c] == [f["timestamp"] for f in flows_b]
    # Cycling: after the dataset ends it wraps to the first row, cycle 2.
    flows_d, meta_d = engine.window(
        now=start + timedelta(seconds=3 * (120 + 5)))
    assert meta_d["cycle"] == 2
    assert flows_d[-1]["sample_id"] == rows[5]["sample_id"]


def _logged_in_client():
    import app as aegis
    client = aegis.app.test_client()
    resp = client.post("/login", data={"email": "admin@aegis.local",
                                       "password": "aegis-demo"})
    assert resp.status_code == 302
    return client


def test_flask_replay_endpoints_consistent_and_protected():
    import app as aegis
    anon = aegis.app.test_client()
    assert anon.get("/api/traffic").status_code == 401
    assert anon.get("/").status_code == 302

    health = anon.get("/health").get_json()
    assert health["mode"] == "replay"
    assert health["replay"] is True and health["demo"] is True
    assert health["model_loaded"] is False
    assert health["dataset_rows"] == 120
    assert health["bundled_synthetic"] is True

    client = _logged_in_client()
    home = client.get("/").get_data(as_text=True)
    assert "REPLAY MODE — replay of labelled test samples" in home
    assert "not live capture" in home
    assert "simulated traffic data" not in home

    traffic = client.get("/api/traffic").get_json()
    stats = client.get("/api/live-stats").get_json()
    incidents = client.get("/api/incidents").get_json()
    summary = client.get("/api/incident-summary").get_json()
    prediction = client.get("/api/prediction").get_json()

    for payload in (traffic, stats, incidents, summary, prediction):
        assert payload["mode"] == "replay"
        assert payload["replay"] is True and payload["demo"] is True
        assert payload["dataset_rows"] == 120

    s = stats["stats"]
    assert s["total_flows"] == 120
    assert s["label_benign"] + s["label_attack"] == s["total_flows"]
    assert prediction["total_traffic"] == s["total_flows"]
    assert prediction["benign_traffic"] == s["label_benign"]
    assert prediction["attack_traffic"] == s["label_attack"]
    assert summary["total_incidents"] == incidents["total_incidents"]
    assert summary["total_incidents"] == len(incidents["incidents"])
    assert summary["high_threats"] + summary["critical_threats"] <= \
        summary["total_incidents"]

    rows = traffic["traffic"]
    assert 0 < len(rows) <= 24
    assert all(r["replay"] and r["label"] in ("BENIGN", "ATTACK")
               for r in rows)
    # Newest first, timestamps non-increasing.
    stamps = [r["timestamp"] for r in rows]
    assert stamps == sorted(stamps, reverse=True)
    # No old invented totals anywhere.
    assert s["total_flows"] != 9386

    upload = client.post("/api/upload", data={}).get_json()
    assert upload["replay"] is True
    assert "labelled test samples" in upload["error"]
