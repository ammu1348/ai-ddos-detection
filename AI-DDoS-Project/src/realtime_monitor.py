import json
import os
import time
import datetime

import joblib
import numpy as np
import pandas as pd

from live_feature_extractor import (
    capture_live_traffic,
    extract_features,
    flows
)

from threat_engine import ThreatEngine
from security_agent import SecurityAgent


# ============================================================
# CONFIGURATION
# ============================================================

BINARY_MODEL_PATH = ".\\models\\ddos_xgboost.pkl"

# 81-feature live-compatible attack classifier
ATTACK_TYPE_MODEL_PATH = (
    ".\\models\\ddos_attack_type_random_forest_live.pkl"
)

ATTACK_TYPE_ENCODER_PATH = (
    ".\\models\\attack_type_label_encoder_rf_live.pkl"
)

PACKETS_PER_CYCLE = 100

WAIT_BETWEEN_CYCLES = 2

# Binary XGBoost attack threshold
ATTACK_THRESHOLD = 0.70

# Attack-type Random Forest confidence threshold
ATTACK_TYPE_CONFIDENCE_THRESHOLD = 0.70


# ============================================================
# STARTUP
# ============================================================

print("=" * 70)
print("AEGIS AI OVERWATCH - REAL-TIME MONITOR")
print("=" * 70)
print()


# ============================================================
# LOAD BINARY MODEL
# ============================================================

print("Loading binary XGBoost model...")

binary_model = joblib.load(
    BINARY_MODEL_PATH
)

print(
    "Binary XGBoost model loaded successfully."
)

print()


# ============================================================
# LOAD ATTACK TYPE MODEL
# ============================================================

print("Loading attack-type Random Forest model...")

attack_type_model = joblib.load(
    ATTACK_TYPE_MODEL_PATH
)

attack_type_encoder = joblib.load(
    ATTACK_TYPE_ENCODER_PATH
)

print(
    "Attack-type Random Forest model loaded successfully."
)

print(
    f"Attack-type Random Forest expects "
    f"{len(attack_type_model.feature_names_in_)} features."
)

print()


# ============================================================
# MODEL FEATURE ORDER
# ============================================================

EXPECTED_FEATURES = binary_model.get_booster().feature_names

print(
    f"Binary model expects {len(EXPECTED_FEATURES)} features."
)

print()


# ============================================================
# VERIFY FEATURE COMPATIBILITY
# ============================================================

attack_type_features = list(
    attack_type_model.feature_names_in_
)

binary_features = list(
    EXPECTED_FEATURES
)

if attack_type_features != binary_features:

    print("=" * 70)
    print("ERROR: MODEL FEATURE MISMATCH")
    print("=" * 70)

    print()

    print(
        "Binary XGBoost feature count:",
        len(binary_features)
    )

    print(
        "Random Forest feature count:",
        len(attack_type_features)
    )

    print()

    print(
        "The attack-type model must use the same "
        "81 features as the binary model."
    )

    print()

    raise RuntimeError(
        "Binary XGBoost and Random Forest feature "
        "sets do not match."
    )

print(
    "XGBoost and Random Forest feature sets match."
)

print()


# ============================================================
# THREAT ENGINE
# ============================================================

threat_engine = ThreatEngine(
    time_window_seconds=30
)

print(
    "Threat Engine loaded successfully."
)

print()


# ============================================================
# SECURITY AGENT
# ============================================================

security_agent = SecurityAgent()

print(
    "Agentic Security Engine loaded successfully."
)

print()


# ============================================================
# PROTOCOL NAME
# ============================================================

def get_protocol_name(protocol):

    protocol = int(protocol)

    if protocol == 6:
        return "TCP"

    elif protocol == 17:
        return "UDP"

    elif protocol == 1:
        return "ICMP"

    else:
        return str(protocol)


# ============================================================
# FLOW INFORMATION
# ============================================================

def get_flow_information(flow_key, flow_data):

    source_ip = flow_data.get(
        "src_ip",
        "Unknown"
    )

    destination_ip = flow_data.get(
        "dst_ip",
        "Unknown"
    )

    source_port = flow_data.get(
        "src_port",
        0
    )

    destination_port = flow_data.get(
        "dst_port",
        0
    )

    protocol = flow_data.get(
        "protocol",
        0
    )

    return {
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "source_port": source_port,
        "destination_port": destination_port,
        "protocol": get_protocol_name(protocol)
    }


# ============================================================
# TRAFFIC VOLUME
# ============================================================

def get_traffic_volume(flow_data):

    forward_sizes = flow_data.get(
        "fwd_sizes",
        []
    )

    backward_sizes = flow_data.get(
        "bwd_sizes",
        []
    )

    packet_count = (
        len(forward_sizes)
        +
        len(backward_sizes)
    )

    byte_count = (
        sum(forward_sizes)
        +
        sum(backward_sizes)
    )

    return packet_count, byte_count


# ============================================================
# ATTACK TYPE PREDICTION
# ============================================================

def predict_attack_type(X_live):

    prediction = attack_type_model.predict(
        X_live
    )[0]

    predicted_attack_type = (
        attack_type_encoder.inverse_transform(
            [prediction]
        )[0]
    )

    probabilities = attack_type_model.predict_proba(
        X_live
    )[0]

    confidence = float(
        np.max(probabilities)
    )

    # Only accept the attack type when the
    # Random Forest is sufficiently confident.
    if confidence >= ATTACK_TYPE_CONFIDENCE_THRESHOLD:

        attack_type = predicted_attack_type

    else:

        attack_type = "UNCONFIRMED"

    return attack_type, confidence


# ============================================================
# PRINT INCIDENT
# ============================================================

def print_incident(
    incident,
    prediction_probability,
    attack_type,
    attack_type_confidence,
    agent_result
):

    print()
    print("-" * 70)

    print(
        f"Source IP       : "
        f"{incident['source_ip']}"
    )

    print(
        f"Destination IP  : "
        f"{incident['destination_ip']}"
    )

    print(
        f"Protocol        : "
        f"{incident['protocol']}"
    )

    print(
        f"ML Attack Prob. : "
        f"{prediction_probability * 100:.2f}%"
    )

    print(
        f"Attack Type     : "
        f"{attack_type}"
    )

    print(
        f"Type Confidence : "
        f"{attack_type_confidence * 100:.2f}%"
    )

    print(
        f"Prediction      : "
        f"{incident['prediction']}"
    )

    print(
        f"Severity        : "
        f"{incident['severity']}"
    )

    print(
        f"Action          : "
        f"{incident['action']}"
    )

    print(
        f"Suspicious/30s  : "
        f"{incident['suspicious_flows_30s']}"
    )

    print(
        f"Destinations/30s: "
        f"{incident['unique_destinations_30s']}"
    )

    print(
        f"Packets/30s     : "
        f"{incident['packets_30s']}"
    )

    print(
        f"Bytes/30s       : "
        f"{incident['bytes_30s']}"
    )

    print(
        f"Avg Probability : "
        f"{incident['average_attack_probability_30s'] * 100:.2f}%"
    )

    print(
        f"Agent Decision  : "
        f"{agent_result['agent_decision']}"
    )

    print(
        f"Agent Action    : "
        f"{agent_result['recommended_action']}"
    )

    print(
        f"Agent Reason    : "
        f"{agent_result['reason']}"
    )

    print("-" * 70)


# ============================================================
# REAL-TIME MONITOR
# ============================================================

def start_monitor():

    cycle_number = 1

    total_flows = 0

    MAX_LIVE_TRAFFIC = 50
    live_traffic_buffer = []

    # ML-level statistics
    total_ml_suspicious = 0

    # Final security statistics
    total_agent_suspicious = 0
    total_confirmed_attacks = 0
    total_benign = 0

    total_attack_type_predictions = 0

    total_agent_decisions = 0

    print("=" * 70)
    print("REAL-TIME DDoS MONITORING STARTED")
    print("=" * 70)

    print()

    print(
        "Press CTRL+C to stop monitoring."
    )

    print()

    try:

        while True:

            print()
            print("=" * 70)

            print(
                f"MONITORING CYCLE {cycle_number}"
            )

            print("=" * 70)

            print()

            # ------------------------------------------------
            # CAPTURE TRAFFIC
            # ------------------------------------------------

            print(
                f"Capturing "
                f"{PACKETS_PER_CYCLE} packets..."
            )

            print()

            capture_live_traffic(
                PACKETS_PER_CYCLE
            )

            # ------------------------------------------------
            # CHECK FLOWS
            # ------------------------------------------------

            if not flows:

                print(
                    "No network flows detected."
                )

                cycle_number += 1

                time.sleep(
                    WAIT_BETWEEN_CYCLES
                )

                continue

            print(
                f"Flows detected: "
                f"{len(flows)}"
            )

            print()

            cycle_flows = 0

            # ML-level count
            cycle_ml_suspicious = 0

            # Final security counts
            cycle_agent_suspicious = 0
            cycle_confirmed = 0
            cycle_benign = 0

            # ------------------------------------------------
            # ANALYZE EACH FLOW
            # ------------------------------------------------

            for flow_key, flow_data in flows.items():

                try:

                    # ----------------------------------------
                    # EXTRACT FEATURES
                    # ----------------------------------------

                    features = extract_features(
                        flow_data
                    )

                    # ----------------------------------------
                    # CHECK FEATURES
                    # ----------------------------------------

                    missing_features = [
                        feature
                        for feature in EXPECTED_FEATURES
                        if feature not in features
                    ]

                    if missing_features:

                        print(
                            "WARNING: Missing features:"
                        )

                        print(
                            missing_features
                        )

                        continue

                    # ----------------------------------------
                    # CREATE MODEL INPUT
                    # ----------------------------------------

                    feature_values = []

                    for feature in EXPECTED_FEATURES:

                        value = features[
                            feature
                        ]

                        feature_values.append(
                            value
                        )

                    X_live = pd.DataFrame(
                        [
                            feature_values
                        ],
                        columns=EXPECTED_FEATURES
                    )

                    # ----------------------------------------
                    # CLEAN VALUES
                    # ----------------------------------------

                    X_live = X_live.replace(
                        [
                            np.inf,
                            -np.inf
                        ],
                        np.nan
                    )

                    if X_live.isnull().any().any():

                        print(
                            "WARNING: Invalid feature values."
                        )

                        continue

                    # ----------------------------------------
                    # BINARY XGBOOST PREDICTION
                    # ----------------------------------------

                    prediction = binary_model.predict(
                        X_live
                    )[0]

                    probabilities = (
                        binary_model.predict_proba(
                            X_live
                        )[0]
                    )

                    attack_probability = float(
                        probabilities[1]
                    )

                    # ----------------------------------------
                    # FLOW INFORMATION
                    # ----------------------------------------

                    network_info = get_flow_information(
                        flow_key,
                        flow_data
                    )

                    packet_count, byte_count = (
                        get_traffic_volume(
                            flow_data
                        )
                    )

                    # ----------------------------------------
                    # ML SUSPICION
                    # ----------------------------------------

                    ml_suspicious = (
                        prediction == 1
                        and
                        attack_probability >= ATTACK_THRESHOLD
                    )

                    if ml_suspicious:

                        cycle_ml_suspicious += 1

                        total_ml_suspicious += 1

                    # ----------------------------------------
                    # ATTACK TYPE CLASSIFICATION
                    # ----------------------------------------

                    attack_type = "BENIGN"

                    attack_type_confidence = 0.0

                    if ml_suspicious:

                        attack_type, attack_type_confidence = (
                            predict_attack_type(
                                X_live
                            )
                        )

                        total_attack_type_predictions += 1

                    # ----------------------------------------
                    # THREAT ENGINE INPUT
                    #
                    # IMPORTANT:
                    # Include ports so ThreatEngine can
                    # recognize DNS, mDNS and SSDP.
                    # ----------------------------------------

                    threat_input = {

                        "source_ip":
                            network_info[
                                "source_ip"
                            ],

                        "destination_ip":
                            network_info[
                                "destination_ip"
                            ],

                        "source_port":
                            network_info[
                                "source_port"
                            ],

                        "destination_port":
                            network_info[
                                "destination_port"
                            ],

                        "protocol":
                            network_info[
                                "protocol"
                            ],

                        "attack_probability":
                            attack_probability,

                        "packet_count":
                            packet_count,

                        "byte_count":
                            byte_count
                    }

                    # ----------------------------------------
                    # THREAT ENGINE ANALYSIS
                    # ----------------------------------------

                    incident = threat_engine.analyze(
                        threat_input
                    )

                    # ----------------------------------------
                    # AGENTIC SECURITY ANALYSIS
                    # ----------------------------------------

                    agent_result = security_agent.evaluate(
                        threat_input,
                        incident
                    )

                    total_agent_decisions += 1

                    cycle_flows += 1

                    total_flows += 1

                    # ----------------------------------------
                    # FINAL SECURITY DECISION COUNTS
                    # ----------------------------------------

                    agent_decision = (
                        agent_result[
                            "agent_decision"
                        ]
                    )

                    if agent_decision == "NORMAL":

                        cycle_benign += 1

                        total_benign += 1

                    elif agent_decision == "SUSPICIOUS":

                        cycle_agent_suspicious += 1

                        total_agent_suspicious += 1

                    elif (
                        agent_decision
                        == "CONFIRMED_ATTACK"
                    ):

                        cycle_confirmed += 1

                        total_confirmed_attacks += 1

                    # ----------------------------------------
                    # DISPLAY FLOW
                    # ----------------------------------------

                    print(
                        f"[FLOW {cycle_flows}] "
                        f"{network_info['source_ip']}:"
                        f"{network_info['source_port']} "
                        f"-> "
                        f"{network_info['destination_ip']}:"
                        f"{network_info['destination_port']}"
                    )

                    print(
                        f"  Protocol        : "
                        f"{network_info['protocol']}"
                    )

                    print(
                        f"  Packets         : "
                        f"{packet_count}"
                    )

                    print(
                        f"  Bytes           : "
                        f"{byte_count}"
                    )

                    print(
                        f"  Attack Prob.    : "
                        f"{attack_probability * 100:.2f}%"
                    )

                    print(
                        f"  ML Prediction   : "
                        f"{'ATTACK' if prediction == 1 else 'BENIGN'}"
                    )

                    print(
                        f"  Attack Type     : "
                        f"{attack_type}"
                    )

                    if ml_suspicious:

                        print(
                            f"  Type Confidence : "
                            f"{attack_type_confidence * 100:.2f}%"
                        )

                    print(
                        f"  Threat Engine   : "
                        f"{incident['prediction']}"
                    )

                    print(
                        f"  Threat Severity : "
                        f"{incident['severity']}"
                    )

                    print(
                        f"  Threat Action   : "
                        f"{incident['action']}"
                    )

                    print(
                        f"  Agent Decision  : "
                        f"{agent_result['agent_decision']}"
                    )

                    print(
                        f"  Agent Action    : "
                        f"{agent_result['recommended_action']}"
                    )

                    # ----------------------------------------
                    # SHOW AGENT REASON
                    # ----------------------------------------

                    print(
                        f"  Agent Reason    : "
                        f"{agent_result['reason']}"
                    )

                    # ----------------------------------------
                    # LIVE TRAFFIC BUFFER
                    # ----------------------------------------

                    live_flow = {
                        "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                        "source_ip": network_info["source_ip"],
                        "destination_ip": network_info["destination_ip"],
                        "source_port": network_info["source_port"],
                        "destination_port": network_info["destination_port"],
                        "protocol": network_info["protocol"],
                        "packet_count": packet_count,
                        "byte_count": byte_count,
                        "attack_probability": attack_probability,
                        "ml_prediction": "ATTACK" if prediction == 1 else "BENIGN",
                        "attack_type": attack_type,
                        "agent_decision": agent_result["agent_decision"],
                        "agent_action": agent_result["recommended_action"]
                    }

                    live_traffic_buffer.insert(0, live_flow)

                    if len(live_traffic_buffer) > MAX_LIVE_TRAFFIC:
                        live_traffic_buffer = live_traffic_buffer[:MAX_LIVE_TRAFFIC]

                    # ----------------------------------------
                    # SHOW SECURITY CONTEXT
                    # ----------------------------------------

                    if (
                        agent_result["agent_decision"]
                        != "NORMAL"
                    ):

                        print(
                            f"  Suspicious/30s  : "
                            f"{incident['suspicious_flows_30s']}"
                        )

                        print(
                            f"  Destinations/30s: "
                            f"{incident['unique_destinations_30s']}"
                        )

                        print(
                            f"  Packets/30s     : "
                            f"{incident['packets_30s']}"
                        )

                        print(
                            f"  Bytes/30s       : "
                            f"{incident['bytes_30s']}"
                        )

                        print(
                            f"  Avg Probability : "
                            f"{incident['average_attack_probability_30s'] * 100:.2f}%"
                        )

                    # ----------------------------------------
                    # PRINT INCIDENT DETAILS
                    # ----------------------------------------

                    if ml_suspicious:

                        print_incident(
                            incident,
                            attack_probability,
                            attack_type,
                            attack_type_confidence,
                            agent_result
                        )

                except Exception as error:

                    print()

                    print(
                        f"Flow analysis error: "
                        f"{error}"
                    )

                    print()

            # ------------------------------------------------
            # CYCLE SUMMARY
            # ------------------------------------------------

            print()

            print("=" * 70)

            print(
                f"CYCLE {cycle_number} SUMMARY"
            )

            print("=" * 70)

            print(
                f"Flows analyzed              : "
                f"{cycle_flows}"
            )

            print(
                f"ML suspicious               : "
                f"{cycle_ml_suspicious}"
            )

            print(
                f"Agent suspicious            : "
                f"{cycle_agent_suspicious}"
            )

            print(
                f"Confirmed attacks           : "
                f"{cycle_confirmed}"
            )

            print(
                f"Benign / allowed            : "
                f"{cycle_benign}"
            )

            print(
                f"Attack-type predictions     : "
                f"{total_attack_type_predictions}"
            )

            print(
                f"Agent decisions             : "
                f"{total_agent_decisions}"
            )

            print(
                f"Total flows analyzed        : "
                f"{total_flows}"
            )

            print(
                f"Total ML suspicious         : "
                f"{total_ml_suspicious}"
            )

            print(
                f"Total Agent suspicious      : "
                f"{total_agent_suspicious}"
            )

            print(
                f"Total confirmed attacks     : "
                f"{total_confirmed_attacks}"
            )

            print(
                f"Incidents in history        : "
                f"{len(threat_engine.get_incidents())}"
            )

            print()

            # ------------------------------------------------
            # SAVE LIVE STATE
            # ------------------------------------------------

            try:
                with open(".\\logs\\live_traffic.json", "w", encoding="utf-8") as f:
                    json.dump(live_traffic_buffer, f, indent=4)

                live_stats = {
                    "total_flows": total_flows,
                    "total_benign": total_benign,
                    "total_ml_suspicious": total_ml_suspicious,
                    "total_agent_suspicious": total_agent_suspicious,
                    "total_confirmed_attacks": total_confirmed_attacks,
                    "cycle_number": cycle_number
                }

                with open(".\\logs\\live_stats.json", "w", encoding="utf-8") as f:
                    json.dump(live_stats, f, indent=4)

            except Exception as e:
                print(f"Error saving live state: {e}")

            cycle_number += 1

            time.sleep(
                WAIT_BETWEEN_CYCLES
            )

    except KeyboardInterrupt:

        print()

        print("=" * 70)
        print("REAL-TIME MONITORING STOPPED")
        print("=" * 70)

        print()

        print(
            f"Total flows analyzed        : "
            f"{total_flows}"
        )

        print(
            f"Total ML suspicious         : "
            f"{total_ml_suspicious}"
        )

        print(
            f"Total Agent suspicious      : "
            f"{total_agent_suspicious}"
        )

        print(
            f"Total confirmed attacks     : "
            f"{total_confirmed_attacks}"
        )

        print(
            f"Total benign / allowed      : "
            f"{total_benign}"
        )

        print(
            f"Attack-type predictions     : "
            f"{total_attack_type_predictions}"
        )

        print(
            f"Agent decisions             : "
            f"{total_agent_decisions}"
        )

        print(
            f"Total incidents saved       : "
            f"{len(threat_engine.get_incidents())}"
        )

        print()

        print(
            "Incident log:"
        )

        print(
            os.path.abspath(
                threat_engine.log_file
            )
        )

        print()

        print(
            "Monitoring ended safely."
        )


# ============================================================
# PROGRAM START
# ============================================================

if __name__ == "__main__":

    start_monitor()