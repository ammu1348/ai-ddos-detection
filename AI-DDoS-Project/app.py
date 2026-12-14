
from flask import Flask, jsonify, redirect, render_template, request, session, url_for
from functools import wraps
from werkzeug.security import check_password_hash, generate_password_hash
import json
import os
import secrets
from datetime import datetime, timedelta

try:
    import pandas as pd
except Exception:
    pd = None
try:
    import joblib
except Exception:
    joblib = None


# Load .env if present (simple parser, no extra dependency)
_env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
if os.path.exists(_env_path):
    for _line in open(_env_path, encoding="utf-8"):
        _line = _line.strip()
        if _line and not _line.startswith("#") and "=" in _line:
            _k, _v = _line.split("=", 1)
            os.environ.setdefault(_k.strip(), _v.strip())

from src.replay import ReplayEngine, load_replay_samples
from src.security_agent import SecurityAgent


app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  MAX_CONTENT_LENGTH=10 * 1024 * 1024)

# --- Admin login (credentials ONLY from environment, never hardcoded) ---
ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "admin@aegis.local").strip().lower()
_admin_hash = os.environ.get("ADMIN_PASSWORD_HASH", "").strip()
_admin_plain = os.environ.get("ADMIN_PASSWORD", "")
if _admin_hash:
    ADMIN_PASSWORD_HASH = _admin_hash
elif _admin_plain:
    ADMIN_PASSWORD_HASH = generate_password_hash(_admin_plain)
else:
    # Demo fallback so college demo works out of the box.
    # Change it by setting ADMIN_EMAIL / ADMIN_PASSWORD in .env (see .env.example).
    ADMIN_PASSWORD_HASH = generate_password_hash("aegis-demo")
    print("WARNING: using demo login admin@aegis.local / aegis-demo - set ADMIN_PASSWORD in .env to change it.")


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("admin_email"):
            if request.path.startswith("/api/"):
                return jsonify({"error": "Login required."}), 401
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if email == ADMIN_EMAIL and check_password_hash(ADMIN_PASSWORD_HASH, password):
            session.clear()
            session["admin_email"] = email
            nxt = request.args.get("next") or "/"
            if not nxt.startswith("/") or nxt.startswith("//"):
                nxt = "/"
            return redirect(nxt)
        error = "Wrong email or password. Please try again."
    return render_template("login.html", error=error)



@app.route("/demo")
def demo():
    """Read-only public demo: no password, sample replay data only."""
    session.clear()
    session["admin_email"] = "demo@aegis.local"
    session["demo"] = True
    return redirect("/")


@app.before_request
def block_demo_changes():
    if session.get("demo") and request.method not in ("GET", "HEAD", "OPTIONS"):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Demo mode is read-only."}), 403
        return redirect("/")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))



# ============================================================
# PATHS
# ============================================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "models", "aegis_xgboost_v2.pkl")
if not os.path.exists(MODEL_PATH):
    MODEL_PATH = os.path.join(BASE_DIR, "models", "ddos_xgboost.pkl")
DATASET_PATH = os.path.join(BASE_DIR, "dataset", "multi_attack", "X_test.csv")
INCIDENT_LOG = os.path.join(BASE_DIR, "logs", "incidents.json")
TRAFFIC_LOG = os.path.join(BASE_DIR, "logs", "live_traffic.json")
STATS_LOG = os.path.join(BASE_DIR, "logs", "live_stats.json")


# ============================================================
# LOAD XGBOOST MODEL
# ============================================================

print("=" * 70)
print("AEGIS AI OVERWATCH - FLASK DASHBOARD")
print("=" * 70)
print()

# Replay mode: on Render free the large model/dataset are not in Git,
# so instead of inventing random traffic the dashboard replays a fixed
# set of labelled test samples (see src/replay.py). DEMO_MODE=1 is kept
# as the switch name for compatibility; REPLAY_MODE=1 also works.
# Locally, with the model present, real mode is unchanged.
REPLAY_MODE = (os.environ.get("DEMO_MODE", "").strip() == "1"
               or os.environ.get("REPLAY_MODE", "").strip() == "1")
DEMO_MODE = REPLAY_MODE  # compatibility alias
model = None
EXPECTED_FEATURES = []
if not REPLAY_MODE and joblib is not None and os.path.exists(MODEL_PATH):
    try:
        print("Loading XGBoost model...")
        model = joblib.load(MODEL_PATH)
        EXPECTED_FEATURES = model.get_booster().feature_names
        print("XGBoost model loaded successfully.")
        print(f"Model expects {len(EXPECTED_FEATURES)} features.")
    except Exception as error:
        print(f"Model load failed ({error}); switching to REPLAY mode.")
        model = None
if model is None:
    REPLAY_MODE = True
    DEMO_MODE = True
    print("REPLAY MODE: model not deployed - replaying labelled test samples.")
print()


# ============================================================
# LOAD SECURITY AGENT
# ============================================================

print("Loading Security Agent...")

security_agent = SecurityAgent()

print("Security Agent loaded successfully.")
print()

# Labelled replay engine (used whenever the model is not deployed).
replay_engine = None
if REPLAY_MODE:
    _replay_rows, _replay_source = load_replay_samples(BASE_DIR)
    replay_engine = ReplayEngine(
        _replay_rows,
        _replay_source,
        interval_seconds=float(os.environ.get("REPLAY_INTERVAL_SECONDS", "3")),
        window_size=int(os.environ.get("REPLAY_WINDOW", "120")),
    )
    print(f"Replay dataset: {len(_replay_rows)} labelled rows "
          f"({_replay_source['source_label']}).")
    print()


# ============================================================
# PREPROCESS DATA
# ============================================================

def preprocess_data(data):

    print()
    print("=" * 70)
    print("AEGIS AI OVERWATCH - DATA PREPROCESSING")
    print("=" * 70)

    print("Original rows    :", len(data))
    print("Original columns :", len(data.columns))

    # --------------------------------------------------------
    # STEP 1: Clean column names
    # --------------------------------------------------------

    data.columns = (
        data.columns
        .astype(str)
        .str.strip()
    )

    # --------------------------------------------------------
    # STEP 2: Check required features
    # --------------------------------------------------------

    missing_features = [
        feature
        for feature in EXPECTED_FEATURES
        if feature not in data.columns
    ]

    if missing_features:

        raise ValueError(
            "Missing required features: "
            + ", ".join(missing_features)
        )

    # --------------------------------------------------------
    # STEP 3: Select model features
    # --------------------------------------------------------

    data = data[EXPECTED_FEATURES].copy()

    print(
        "Selected model features:",
        len(data.columns)
    )

    # --------------------------------------------------------
    # STEP 4: Convert to numeric
    # --------------------------------------------------------

    for column in data.columns:

        data[column] = pd.to_numeric(
            data[column],
            errors="coerce"
        )

    # --------------------------------------------------------
    # STEP 5: Replace infinity
    # --------------------------------------------------------

    data = data.replace(
        [float("inf"), float("-inf")],
        pd.NA
    )

    # --------------------------------------------------------
    # STEP 6: Convert again
    # --------------------------------------------------------

    data = data.apply(
        pd.to_numeric,
        errors="coerce"
    )

    # --------------------------------------------------------
    # STEP 7: Count invalid values
    # --------------------------------------------------------

    invalid_values = int(
        data.isna().sum().sum()
    )

    print(
        "Invalid / missing values:",
        invalid_values
    )

    # --------------------------------------------------------
    # STEP 8: Replace invalid values
    # --------------------------------------------------------

    if invalid_values > 0:

        data = data.fillna(0)

    # --------------------------------------------------------
    # STEP 9: Force float
    # --------------------------------------------------------

    data = data.astype(float)

    # --------------------------------------------------------
    # STEP 10: Final validation
    # --------------------------------------------------------

    non_numeric_columns = [
        column
        for column in data.columns
        if not pd.api.types.is_numeric_dtype(
            data[column]
        )
    ]

    if non_numeric_columns:

        raise ValueError(
            "Non-numeric columns found: "
            + ", ".join(non_numeric_columns)
        )

    print(
        "Final features:",
        len(data.columns)
    )

    print(
        "Final rows:",
        len(data)
    )

    print(
        "Data type:",
        "NUMERIC"
    )

    print(
        "Preprocessing: SUCCESS"
    )

    print("=" * 70)

    return data


# ============================================================
# THREAT LEVEL
# ============================================================

def calculate_threat(attack_percentage):

    if attack_percentage == 0:

        return "LOW"

    elif attack_percentage <= 25:

        return "MEDIUM"

    elif attack_percentage <= 75:

        return "HIGH"

    else:

        return "CRITICAL"


# ============================================================
# LOAD INCIDENT HISTORY
# ============================================================

def load_incidents():

    if not os.path.exists(INCIDENT_LOG):

        return []

    try:

        with open(
            INCIDENT_LOG,
            "r",
            encoding="utf-8"
        ) as file:

            data = json.load(file)

        if isinstance(data, list):

            return data

        return []

    except Exception as error:

        print(
            "Incident log error:",
            error
        )

        return []


# ============================================================
# SECURITY AGENT ANALYSIS
# ============================================================

def analyze_incident_with_agent(incident):

    try:

        # ----------------------------------------------------
        # Reconstruct the flow information expected by the
        # Security Agent from the stored incident.
        # ----------------------------------------------------

        flow_info = {

            "source_ip":
                incident.get(
                    "source_ip",
                    "UNKNOWN"
                ),

            "destination_ip":
                incident.get(
                    "destination_ip",
                    "UNKNOWN"
                ),

            "source_port":
                incident.get(
                    "source_port",
                    0
                ),

            "destination_port":
                incident.get(
                    "destination_port",
                    0
                ),

            "protocol":
                incident.get(
                    "protocol",
                    "UNKNOWN"
                ),

            "attack_probability":
                float(
                    incident.get(
                        "attack_probability",
                        0
                    )
                ),

            "packet_count":
                int(
                    incident.get(
                        "packet_count",
                        0
                    )
                ),

            "byte_count":
                int(
                    incident.get(
                        "byte_count",
                        0
                    )
                )
        }

        # ----------------------------------------------------
        # Reconstruct the Threat Engine result.
        # ----------------------------------------------------

        threat_result = {

            "prediction":
                incident.get(
                    "prediction",
                    "BENIGN"
                ),

            "severity":
                incident.get(
                    "severity",
                    "LOW"
                ),

            "action":
                incident.get(
                    "action",
                    "ALLOW"
                ),

            "suspicious_flows_30s":
                int(
                    incident.get(
                        "suspicious_flows_30s",
                        0
                    )
                ),

            "unique_destinations_30s":
                int(
                    incident.get(
                        "unique_destinations_30s",
                        0
                    )
                ),

            "packets_30s":
                int(
                    incident.get(
                        "packets_30s",
                        0
                    )
                ),

            "bytes_30s":
                int(
                    incident.get(
                        "bytes_30s",
                        0
                    )
                ),

            "average_attack_probability_30s":
                float(
                    incident.get(
                        "average_attack_probability_30s",
                        flow_info["attack_probability"]
                    )
                )
        }

        # ----------------------------------------------------
        # Ask Security Agent for its decision.
        # ----------------------------------------------------

        agent_result = security_agent.evaluate(
            flow_info,
            threat_result
        )

        return {

            "agent_decision":
                agent_result.get(
                    "agent_decision",
                    "UNKNOWN"
                ),

            "agent_action":
                agent_result.get(
                    "recommended_action",
                    "MONITOR"
                ),

            "agent_reason":
                agent_result.get(
                    "reason",
                    "No reasoning available."
                )
        }

    except Exception as error:

        print(
            "Security Agent analysis error:",
            error
        )

        return {

            "agent_decision":
                "UNKNOWN",

            "agent_action":
                "MONITOR",

            "agent_reason":
                "Security Agent analysis unavailable."
        }



# ============================================================
# LABELLED REPLAY (only when the model is not deployed)
# ============================================================
# One snapshot feeds traffic, incidents, stats, summary and the
# prediction counts, so every panel is derived from the same replay
# window and the numbers always agree. Agent decisions come from the
# real SecurityAgent; context counts (suspicious flows / destinations /
# packets in the last 30 replay seconds) are counted from the window,
# not hardcoded.

def _replay_snapshot():
    flows, meta = replay_engine.window()  # oldest first
    interval = replay_engine.interval
    context_span = max(1, int(30 / interval))  # rows covering ~30s

    for i, flow in enumerate(flows):
        recent = flows[max(0, i - context_span + 1):i + 1]
        same_source = [f for f in recent
                       if f["source_ip"] == flow["source_ip"]]
        suspicious = [f for f in same_source
                      if f["attack_probability"] >= 0.70]
        flow["suspicious_flows_30s"] = len(suspicious)
        flow["unique_destinations_30s"] = len(
            {f["destination_ip"] for f in same_source})
        flow["packets_30s"] = sum(f["packet_count"] for f in same_source)
        flow["bytes_30s"] = sum(f["byte_count"] for f in same_source)
        flow["average_attack_probability_30s"] = round(
            sum(f["attack_probability"] for f in same_source)
            / len(same_source), 4) if same_source else flow["attack_probability"]

        agent = security_agent.evaluate(
            flow,
            {"prediction": flow["ml_prediction"],
             "suspicious_flows_30s": flow["suspicious_flows_30s"],
             "unique_destinations_30s": flow["unique_destinations_30s"]},
        )
        flow["agent_decision"] = agent["agent_decision"]
        flow["agent_action"] = agent["recommended_action"]
        flow["agent_reason"] = agent["reason"]
    # The agent keeps a decision history; cap it so replay polling
    # cannot grow memory without bound.
    if len(security_agent.decisions) > 500:
        security_agent.decisions = security_agent.decisions[-500:]

    incidents = []
    for flow in flows:
        if flow["agent_decision"] == "NORMAL":
            continue
        prob = flow["attack_probability"]
        if flow["agent_decision"] == "CONFIRMED_ATTACK":
            severity = "CRITICAL" if prob >= 0.95 else "HIGH"
        else:
            severity = "HIGH" if prob >= 0.85 else "MEDIUM"
        incidents.append({
            **flow,
            "prediction": flow["agent_decision"],
            "severity": severity,
            "action": flow["agent_action"],
        })

    stats = {
        "total_flows": len(flows),
        "total_benign": sum(1 for f in flows
                            if f["agent_decision"] == "NORMAL"),
        "total_ml_suspicious": sum(1 for f in flows
                                   if f["ml_prediction"] == "ATTACK"),
        "total_confirmed_attacks": sum(
            1 for f in flows if f["agent_decision"] == "CONFIRMED_ATTACK"),
        "label_benign": sum(1 for f in flows if f["label"] == "BENIGN"),
        "label_attack": sum(1 for f in flows if f["label"] == "ATTACK"),
        "demo": True,
        "replay": True,
    }
    return {
        "flows": list(reversed(flows)),          # newest first
        "incidents": list(reversed(incidents)),  # newest first
        "stats": stats,
        "meta": meta,
    }


@app.route("/health")
def health():
    payload = {"status": "ok", "service": "aegis-ai-overwatch",
               "mode": "replay" if REPLAY_MODE else "real",
               "demo": REPLAY_MODE, "replay": REPLAY_MODE,
               "model_loaded": model is not None}
    if REPLAY_MODE and replay_engine is not None:
        payload.update({
            "replay_source": replay_engine.source_info["source"],
            "replay_source_label": replay_engine.source_info["source_label"],
            "bundled_synthetic": replay_engine.source_info["bundled_synthetic"],
            "dataset_rows": len(replay_engine.rows),
        })
    return jsonify(payload)


# ============================================================
# HOME
# ============================================================

@app.route("/")
@login_required
def home():

    return render_template(
        "index.html",
        admin_email=session.get("admin_email", ""),
        demo_mode=REPLAY_MODE,
        replay_mode=REPLAY_MODE,
        replay_source_label=(replay_engine.source_info["source_label"]
                             if replay_engine else ""),
        replay_dataset_rows=(len(replay_engine.rows)
                             if replay_engine else 0)
    )


# ============================================================
# INCIDENT HISTORY
# ============================================================

@app.route("/api/incidents")
@login_required
def incidents():

    try:

        if REPLAY_MODE:
            snapshot = _replay_snapshot()
            return jsonify({
                **snapshot["meta"],
                "incidents": snapshot["incidents"],
                "total_incidents": len(snapshot["incidents"]),
            })

        incident_data = load_incidents()

        # ----------------------------------------------------
        # Newest incidents first
        # ----------------------------------------------------

        incident_data = list(
            reversed(incident_data)
        )

        # ----------------------------------------------------
        # Add Security Agent decision to each incident.
        # ----------------------------------------------------

        enriched_incidents = []

        for incident in incident_data:

            incident_copy = dict(
                incident
            )

            agent_result = analyze_incident_with_agent(
                incident_copy
            )

            incident_copy.update(
                agent_result
            )

            enriched_incidents.append(
                incident_copy
            )

        return jsonify({

            "incidents":
                enriched_incidents,

            "total_incidents":
                len(enriched_incidents)

        })

    except Exception as error:

        return jsonify({

            "error":
                str(error),

            "incidents":
                [],

            "total_incidents":
                0

        }), 500


# ============================================================
# INCIDENT SUMMARY
# ============================================================

@app.route("/api/incident-summary")
@login_required
def incident_summary():

    try:

        if REPLAY_MODE:
            snapshot = _replay_snapshot()
            incident_data = snapshot["incidents"]
            meta = snapshot["meta"]
        else:
            incident_data = load_incidents()
            meta = {}

        total_incidents = len(
            incident_data
        )

        suspicious_count = 0

        high_count = 0

        critical_count = 0

        for incident in incident_data:

            prediction = str(
                incident.get(
                    "prediction",
                    ""
                )
            ).upper()

            severity = str(
                incident.get(
                    "severity",
                    ""
                )
            ).upper()

            if prediction == "SUSPICIOUS":

                suspicious_count += 1

            if severity == "HIGH":

                high_count += 1

            if severity == "CRITICAL":

                critical_count += 1

        return jsonify({
            **meta,

            "total_incidents":
                total_incidents,

            "suspicious_incidents":
                suspicious_count,

            "high_threats":
                high_count,

            "critical_threats":
                critical_count

        })

    except Exception as error:

        return jsonify({

            "error":
                str(error)

        }), 500


# ============================================================
# LIVE TRAFFIC & STATS
# ============================================================

@app.route("/api/traffic")
@login_required
def live_traffic():
    try:
        if REPLAY_MODE:
            snapshot = _replay_snapshot()
            return jsonify({**snapshot["meta"],
                            "traffic": snapshot["flows"][:24]})
        traffic_log = TRAFFIC_LOG
        if not os.path.exists(traffic_log):
            return jsonify({"traffic": []})
        
        with open(traffic_log, "r", encoding="utf-8") as file:
            data = json.load(file)
            
        return jsonify({"traffic": data})
    except Exception as error:
        return jsonify({"error": str(error), "traffic": []}), 500

@app.route("/api/live-stats")
@login_required
def live_stats():
    try:
        if REPLAY_MODE:
            snapshot = _replay_snapshot()
            return jsonify({**snapshot["meta"],
                            "stats": snapshot["stats"]})
        stats_log = STATS_LOG
        if not os.path.exists(stats_log):
            return jsonify({"stats": {}})
            
        with open(stats_log, "r", encoding="utf-8") as file:
            data = json.load(file)
            
        return jsonify({"stats": data})
    except Exception as error:
        return jsonify({"error": str(error), "stats": {}}), 500


# ============================================================
# DEFAULT CSV PREDICTION
# ============================================================

@app.route("/api/prediction")
@login_required
def prediction():
    if REPLAY_MODE or model is None or pd is None:
        snapshot = _replay_snapshot()
        stats = snapshot["stats"]
        total = stats["total_flows"]
        attack_percentage = round(
            100 * stats["label_attack"] / total, 2) if total else 0
        return jsonify({**snapshot["meta"],
                        "message": "Replay mode: counts below are the true labels "
                                   "of the labelled samples in the current replay "
                                   "window. The trained model is not deployed on "
                                   "this server; run locally with models/ present "
                                   "for real prediction.",
                        "total_traffic": total,
                        "benign_traffic": stats["label_benign"],
                        "attack_traffic": stats["label_attack"],
                        "ml_attack_traffic": stats["total_ml_suspicious"],
                        "attack_percentage": attack_percentage,
                        "threat_level": calculate_threat(attack_percentage)})
    try:

        data = pd.read_csv(
            DATASET_PATH,
            low_memory=False
        )

        data = preprocess_data(
            data
        )

        predictions = model.predict(
            data
        )

        attack_count = int(
            (predictions == 1).sum()
        )

        benign_count = int(
            (predictions == 0).sum()
        )

        total_traffic = len(
            data
        )

        if total_traffic > 0:

            attack_percentage = (
                attack_count /
                total_traffic
            ) * 100

        else:

            attack_percentage = 0

        threat_level = calculate_threat(
            attack_percentage
        )

        return jsonify({

            "total_traffic":
                total_traffic,

            "benign_traffic":
                benign_count,

            "attack_traffic":
                attack_count,

            "attack_percentage":
                round(
                    attack_percentage,
                    2
                ),

            "threat_level":
                threat_level

        })

    except Exception as error:

        print(
            "Prediction error:",
            error
        )

        return jsonify({

            "error":
                str(error)

        }), 500



# ============================================================
# PCAP UPLOAD + INCIDENT DATABASE
# ============================================================

@app.route("/api/upload-pcap", methods=["POST"])
@login_required
def upload_pcap():
    if REPLAY_MODE or model is None or pd is None:
        return jsonify({"demo": True, "replay": True, "mode": "replay",
                        "error": "Replay mode: PCAP analysis needs the trained model, "
                                 "which runs locally (kept out of Git)."}), 200
    if "file" not in request.files or request.files["file"].filename == "":
        return jsonify({"error": "No PCAP file uploaded."}), 400
    file = request.files["file"]
    if not file.filename.lower().endswith((".pcap", ".pcapng")):
        return jsonify({"error": "Only .pcap / .pcapng files are accepted."}), 400
    try:
        from src.pcap_analysis import flows_from_pcap_bytes
        from src.incidents_db import save_incident, severity_for
        rows = flows_from_pcap_bytes(file.read())
        if not rows:
            return jsonify({"error": "No IP flows found in this PCAP."}), 400
        frame = pd.DataFrame(rows)
        for feature in EXPECTED_FEATURES:
            if feature not in frame.columns:
                frame[feature] = 0
        frame = frame[EXPECTED_FEATURES].apply(pd.to_numeric, errors="coerce").fillna(0)
        probabilities = model.predict_proba(frame)[:, 1]
        results = []
        for prob in probabilities:
            prob = float(prob)
            explanation = explain_probability(frame.iloc[[len(results)]]) if prob >= 0.5 else ""
            incident_id = save_incident(file.filename, prob, explanation) if prob >= 0.5 else None
            results.append({"probability": round(prob, 4),
                            "severity": severity_for(prob),
                            "explanation": explanation,
                            "incident_id": incident_id})
        return jsonify({"flows": len(results), "results": results,
                        "attacks": sum(1 for r in results if r["probability"] >= 0.5)})
    except Exception as error:
        return jsonify({"error": f"PCAP analysis failed: {error}"}), 400


def explain_probability(frame_row):
    """Top SHAP reasons for one alert; empty string if shap unavailable."""
    try:
        import shap
        values = shap.TreeExplainer(model).shap_values(frame_row)[0]
        top = sorted(zip(frame_row.columns, values),
                     key=lambda t: abs(t[1]), reverse=True)[:3]
        return "; ".join(f"{name} ({float(v):+.2f})" for name, v in top)
    except Exception:
        return ""


@app.route("/api/incidents-db")
@login_required
def incidents_db():
    from src.incidents_db import list_incidents
    return jsonify({"incidents": list_incidents()})


# ============================================================
# CSV UPLOAD
# ============================================================

@app.route(
    "/api/upload",
    methods=["POST"]
)
@login_required
def upload():
    if REPLAY_MODE or model is None or pd is None:
        return jsonify({"demo": True, "replay": True, "mode": "replay",
                        "error": "Replay mode: CSV analysis needs the trained model, which is not deployed on this server (it is large and kept out of Git). The dashboard above replays labelled test samples. Run the project locally with models/ present to analyse a CSV for real."}), 200

    if "file" not in request.files:

        return jsonify({

            "error":
                "No file uploaded."

        }), 400

    file = request.files["file"]

    if file.filename == "":

        return jsonify({

            "error":
                "No file selected."

        }), 400

    try:

        print()
        print("=" * 70)
        print("NEW CSV ANALYSIS")
        print("=" * 70)

        print(
            "File:",
            file.filename
        )

        # ----------------------------------------------------
        # READ CSV
        # ----------------------------------------------------

        data = pd.read_csv(
            file,
            low_memory=False
        )

        # ----------------------------------------------------
        # PREPROCESS
        # ----------------------------------------------------

        data = preprocess_data(
            data
        )

        # ----------------------------------------------------
        # PREDICT
        # ----------------------------------------------------

        predictions = model.predict(
            data
        )

        # ----------------------------------------------------
        # RESULTS
        # ----------------------------------------------------

        attack_count = int(
            (predictions == 1).sum()
        )

        benign_count = int(
            (predictions == 0).sum()
        )

        total_traffic = len(
            data
        )

        if total_traffic > 0:

            attack_percentage = (
                attack_count /
                total_traffic
            ) * 100

        else:

            attack_percentage = 0

        threat_level = calculate_threat(
            attack_percentage
        )

        print()
        print("RESULT")
        print("-" * 70)

        print(
            "Total Traffic     :",
            total_traffic
        )

        print(
            "Attack Traffic    :",
            attack_count
        )

        print(
            "Benign Traffic    :",
            benign_count
        )

        print(
            "Attack Percentage :",
            round(
                attack_percentage,
                2
            ),
            "%"
        )

        print(
            "Threat Level      :",
            threat_level
        )

        print("=" * 70)

        return jsonify({

            "total_traffic":
                total_traffic,

            "benign_traffic":
                benign_count,

            "attack_traffic":
                attack_count,

            "attack_percentage":
                round(
                    attack_percentage,
                    2
                ),

            "threat_level":
                threat_level,

            "filename":
                file.filename

        })

    except Exception as error:

        print()
        print("=" * 70)
        print("CSV ANALYSIS ERROR")
        print("=" * 70)

        print(error)

        return jsonify({

            "error":
                str(error)

        }), 400


# ============================================================
# START FLASK
# ============================================================

if __name__ == "__main__":
    # Local: python app.py -> http://127.0.0.1:5000
    # Render: gunicorn app:app binds $PORT (see render.yaml).
    port = int(os.environ.get("PORT", "5000"))
    debug = os.environ.get("FLASK_DEBUG", "").strip() == "1"
    app.run(host="0.0.0.0", port=port, debug=debug)

