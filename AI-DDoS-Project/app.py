
from flask import Flask, jsonify, redirect, render_template, request, session, url_for
from functools import wraps
from werkzeug.security import check_password_hash, generate_password_hash
import pandas as pd
import joblib
import json
import os
import secrets


# Load .env if present (simple parser, no extra dependency)
_env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
if os.path.exists(_env_path):
    for _line in open(_env_path, encoding="utf-8"):
        _line = _line.strip()
        if _line and not _line.startswith("#") and "=" in _line:
            _k, _v = _line.split("=", 1)
            os.environ.setdefault(_k.strip(), _v.strip())

from src.security_agent import SecurityAgent


app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")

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


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))



# ============================================================
# PATHS
# ============================================================

MODEL_PATH = ".\\models\\ddos_xgboost.pkl"

DATASET_PATH = ".\\dataset\\multi_attack\\X_test.csv"

INCIDENT_LOG = ".\\logs\\incidents.json"


# ============================================================
# LOAD XGBOOST MODEL
# ============================================================

print("=" * 70)
print("AEGIS AI OVERWATCH - FLASK DASHBOARD")
print("=" * 70)
print()

print("Loading XGBoost model...")

model = joblib.load(MODEL_PATH)

EXPECTED_FEATURES = model.get_booster().feature_names

print("XGBoost model loaded successfully.")
print(f"Model expects {len(EXPECTED_FEATURES)} features.")
print()


# ============================================================
# LOAD SECURITY AGENT
# ============================================================

print("Loading Security Agent...")

security_agent = SecurityAgent()

print("Security Agent loaded successfully.")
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
# HOME
# ============================================================

@app.route("/")
@login_required
def home():

    return render_template(
        "index.html"
    )


# ============================================================
# INCIDENT HISTORY
# ============================================================

@app.route("/api/incidents")
@login_required
def incidents():

    try:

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

        incident_data = load_incidents()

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
        traffic_log = ".\\logs\\live_traffic.json"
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
        stats_log = ".\\logs\\live_stats.json"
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
# CSV UPLOAD
# ============================================================

@app.route(
    "/api/upload",
    methods=["POST"]
)
@login_required
def upload():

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

    app.run(
        debug=True
    )

