import json
import os
import time
from collections import defaultdict


class ThreatEngine:
    """
    Context-aware threat analysis engine.

    The engine combines ML suspicion with traffic context.
    It does not automatically block traffic.
    """

    def __init__(
        self,
        time_window_seconds=30,
        log_file="logs/incidents.json"
    ):

        self.time_window_seconds = time_window_seconds

        self.recent_events = []
        self.incidents = []

        self.log_file = log_file

        # Create log directory if required
        log_dir = os.path.dirname(self.log_file)

        if log_dir:
            os.makedirs(
                log_dir,
                exist_ok=True
            )

        # Load previous incidents if available
        self._load_incidents()

    # ==================================================
    # INCIDENT STORAGE
    # ==================================================

    def _load_incidents(self):

        if not os.path.exists(self.log_file):
            self.incidents = []
            return

        try:

            with open(
                self.log_file,
                "r",
                encoding="utf-8"
            ) as file:

                data = json.load(file)

                if isinstance(data, list):
                    self.incidents = data
                else:
                    self.incidents = []

        except Exception:

            self.incidents = []

    def _save_incidents(self):

        try:

            with open(
                self.log_file,
                "w",
                encoding="utf-8"
            ) as file:

                json.dump(
                    self.incidents,
                    file,
                    indent=4
                )

        except Exception as error:

            print(
                f"Warning: Could not save incident log: {error}"
            )

    # ==================================================
    # KNOWN NORMAL TRAFFIC
    # ==================================================

    def _get_known_traffic_type(self, flow_info):

        protocol = str(
            flow_info.get(
                "protocol",
                ""
            )
        ).upper()

        source_port = int(
            flow_info.get(
                "source_port",
                0
            ) or 0
        )

        destination_port = int(
            flow_info.get(
                "destination_port",
                0
            ) or 0
        )

        destination_ip = str(
            flow_info.get(
                "destination_ip",
                ""
            )
        )

        # -----------------------------
        # DNS
        # -----------------------------

        if protocol == "UDP":

            if (
                source_port == 53
                or destination_port == 53
            ):

                return "DNS"

        # -----------------------------
        # mDNS
        # -----------------------------

        if (
            protocol == "UDP"
            and (
                source_port == 5353
                or destination_port == 5353
            )
            and (
                destination_ip
                == "224.0.0.251"
            )
        ):

            return "mDNS"

        # -----------------------------
        # SSDP
        # -----------------------------

        if (
            protocol == "UDP"
            and (
                source_port == 1900
                or destination_port == 1900
            )
            and (
                destination_ip
                == "239.255.255.250"
            )
        ):

            return "SSDP"

        return ""

    # ==================================================
    # EVENT CLEANUP
    # ==================================================

    def _cleanup_old_events(self, current_time):

        cutoff = (
            current_time
            - self.time_window_seconds
        )

        self.recent_events = [
            event
            for event in self.recent_events
            if event["timestamp"] >= cutoff
        ]

    # ==================================================
    # MAIN ANALYSIS
    # ==================================================

    def analyze(self, flow_info):

        current_time = time.time()

        # ----------------------------------------------
        # Extract information
        # ----------------------------------------------

        source_ip = str(
            flow_info.get(
                "source_ip",
                ""
            )
        )

        destination_ip = str(
            flow_info.get(
                "destination_ip",
                ""
            )
        )

        protocol = str(
            flow_info.get(
                "protocol",
                ""
            )
        ).upper()

        probability = float(
            flow_info.get(
                "attack_probability",
                0.0
            )
        )

        packets = int(
            flow_info.get(
                "packet_count",
                0
            ) or 0
        )

        bytes_count = int(
            flow_info.get(
                "byte_count",
                0
            ) or 0
        )

        probability = max(
            0.0,
            min(1.0, probability)
        )

        # ----------------------------------------------
        # ML suspicion
        # ----------------------------------------------

        current_suspicious = (
            probability >= 0.70
        )

        # ----------------------------------------------
        # Identify known normal traffic
        # ----------------------------------------------

        known_traffic_type = (
            self._get_known_traffic_type(
                flow_info
            )
        )

        # ----------------------------------------------
        # Only store suspicious events that are
        # relevant to attack-context analysis.
        #
        # Tiny known DNS/mDNS/SSDP traffic does not
        # automatically build an attack history.
        # ----------------------------------------------

        if current_suspicious:

            low_volume = (
                packets < 50
                and bytes_count < 10000
            )

            known_normal_low_volume = (
                known_traffic_type != ""
                and low_volume
            )

            if not known_normal_low_volume:

                self.recent_events.append(
                    {
                        "timestamp": current_time,
                        "source_ip": source_ip,
                        "destination_ip": destination_ip,
                        "protocol": protocol,
                        "probability": probability,
                        "packets": packets,
                        "bytes": bytes_count
                    }
                )

        # ----------------------------------------------
        # Remove old events
        # ----------------------------------------------

        self._cleanup_old_events(
            current_time
        )

        # ==================================================
        # CONTEXT CALCULATION
        # ==================================================

        suspicious_events = (
            self.recent_events
        )

        suspicious_flows = len(
            suspicious_events
        )

        unique_destinations = len(
            {
                event["destination_ip"]
                for event in suspicious_events
                if event["destination_ip"]
            }
        )

        packets_30s = sum(
            event["packets"]
            for event in suspicious_events
        )

        bytes_30s = sum(
            event["bytes"]
            for event in suspicious_events
        )

        if suspicious_flows > 0:

            average_probability = (
                sum(
                    event["probability"]
                    for event in suspicious_events
                )
                / suspicious_flows
            )

        else:

            average_probability = 0.0

        # ==================================================
        # TRAFFIC CONTEXT
        # ==================================================

        high_packet_volume = (
            packets_30s >= 100
        )

        high_byte_volume = (
            bytes_30s >= 50000
        )

        many_destinations = (
            unique_destinations >= 5
        )

        repeated_activity = (
            suspicious_flows >= 5
        )

        high_confidence = (
            average_probability >= 0.90
        )

        # ==================================================
        # STRONG ATTACK CONTEXT
        # ==================================================

        strong_attack_context = (

            high_confidence

            and repeated_activity

            and (
                high_packet_volume
                or high_byte_volume
                or many_destinations
            )
        )

        # ==================================================
        # DECISION
        # ==================================================

        prediction = "BENIGN"
        severity = "LOW"
        action = "ALLOW"

        # ----------------------------------------------
        # Case 1: ML says normal
        # ----------------------------------------------

        if not current_suspicious:

            prediction = "BENIGN"
            severity = "LOW"
            action = "ALLOW"

        # ----------------------------------------------
        # Case 2: Known normal traffic
        # ----------------------------------------------

        elif known_traffic_type:

            low_current_volume = (
                packets < 50
                and bytes_count < 10000
            )

            if low_current_volume:

                prediction = "BENIGN"
                severity = "LOW"
                action = "ALLOW"

            elif strong_attack_context:

                prediction = "CONFIRMED_ATTACK"
                severity = "CRITICAL"
                action = "ALERT"

            else:

                prediction = "SUSPICIOUS"
                severity = "MEDIUM"
                action = "MONITOR"

        # ----------------------------------------------
        # Case 3: Other traffic
        # ----------------------------------------------

        elif strong_attack_context:

            prediction = "CONFIRMED_ATTACK"
            severity = "CRITICAL"
            action = "ALERT"

        elif (
            probability >= 0.80
            and suspicious_flows >= 3
        ):

            prediction = "SUSPICIOUS"
            severity = "HIGH"
            action = "MONITOR"

        elif probability >= 0.90:

            prediction = "SUSPICIOUS"
            severity = "HIGH"
            action = "MONITOR"

        else:

            prediction = "SUSPICIOUS"
            severity = "MEDIUM"
            action = "MONITOR"

        # ==================================================
        # INCIDENT RECORD
        # ==================================================

        incident = {
            "timestamp": time.strftime(
                "%Y-%m-%d %H:%M:%S"
            ),

            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "protocol": protocol,

            "attack_probability": round(
                probability,
                4
            ),

            "prediction": prediction,
            "severity": severity,
            "action": action,

            "packet_count": packets,
            "byte_count": bytes_count,

            "suspicious_flows_30s": (
                suspicious_flows
            ),

            "unique_destinations_30s": (
                unique_destinations
            ),

            "packets_30s": packets_30s,

            "bytes_30s": bytes_30s,

            "average_attack_probability_30s": round(
                average_probability,
                4
            ),

            "known_discovery_traffic": (
                known_traffic_type != ""
            ),

            "known_traffic_type": (
                known_traffic_type
            )
        }

        # ----------------------------------------------
        # Save only meaningful suspicious incidents
        # ----------------------------------------------

        if prediction in (
            "SUSPICIOUS",
            "CONFIRMED_ATTACK"
        ):

            self.incidents.append(
                incident
            )

            self._save_incidents()

        return incident

    # ==================================================
    # INCIDENT ACCESS
    # ==================================================

    def get_incidents(self):

        return self.incidents

    # ==================================================
    # SOURCE ACTIVITY
    # ==================================================

    def get_source_activity(self):

        activity = defaultdict(
            lambda: {
                "flows": 0,
                "packets": 0,
                "bytes": 0,
                "average_probability": 0.0
            }
        )

        for incident in self.incidents:

            source = incident.get(
                "source_ip",
                "unknown"
            )

            activity[source]["flows"] += 1

            activity[source]["packets"] += (
                incident.get(
                    "packet_count",
                    0
                )
            )

            activity[source]["bytes"] += (
                incident.get(
                    "byte_count",
                    0
                )
            )

            activity[source][
                "average_probability"
            ] += incident.get(
                "attack_probability",
                0.0
            )

        for source, data in activity.items():

            if data["flows"] > 0:

                data[
                    "average_probability"
                ] = (
                    data[
                        "average_probability"
                    ]
                    / data["flows"]
                )

        return dict(activity)