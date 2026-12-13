class SecurityAgent:
    """
    Agentic security decision engine for Aegis AI Overwatch.

    The agent observes ML predictions and traffic context,
    reasons about the situation, and recommends an action.

    This version does NOT block traffic automatically.
    """

    def __init__(self):
        self.decisions = []

    # --------------------------------------------------
    # Known normal traffic
    # --------------------------------------------------

    def _is_known_normal_traffic(self, flow_info):
        """
        Identify common legitimate DNS and discovery traffic.
        """

        protocol = str(
            flow_info.get("protocol", "")
        ).upper()

        source_port = int(
            flow_info.get("source_port", 0) or 0
        )

        destination_port = int(
            flow_info.get("destination_port", 0) or 0
        )

        destination_ip = str(
            flow_info.get("destination_ip", "")
        )

        # -----------------------------
        # DNS
        # -----------------------------

        if protocol == "UDP":

            if (
                source_port == 53
                or destination_port == 53
            ):
                return True, "DNS traffic"

        # -----------------------------
        # mDNS
        # -----------------------------

        if (
            protocol == "UDP"
            and (
                source_port == 5353
                or destination_port == 5353
            )
            and destination_ip == "224.0.0.251"
        ):
            return True, "mDNS discovery traffic"

        # -----------------------------
        # SSDP
        # -----------------------------

        if (
            protocol == "UDP"
            and (
                source_port == 1900
                or destination_port == 1900
            )
            and destination_ip == "239.255.255.250"
        ):
            return True, "SSDP discovery traffic"

        return False, ""

    # --------------------------------------------------
    # Main agent evaluation
    # --------------------------------------------------

    def evaluate(self, flow_info, threat_result):
        """
        Evaluate a live network flow using:

        - ML attack probability
        - packet count
        - byte count
        - repeated suspicious activity
        - number of destinations
        - protocol
        - known normal traffic
        - ThreatEngine context
        """

        probability = float(
            flow_info.get(
                "attack_probability",
                0.0
            )
        )

        probability = max(
            0.0,
            min(1.0, probability)
        )

        packets = int(
            flow_info.get(
                "packet_count",
                0
            )
        )

        bytes_count = int(
            flow_info.get(
                "byte_count",
                0
            )
        )

        suspicious_flows = int(
            threat_result.get(
                "suspicious_flows_30s",
                0
            )
        )

        destinations = int(
            threat_result.get(
                "unique_destinations_30s",
                0
            )
        )

        threat_prediction = threat_result.get(
            "prediction",
            "BENIGN"
        )

        protocol = str(
            flow_info.get(
                "protocol",
                ""
            )
        ).upper()

        # --------------------------------------------------
        # Check for known normal traffic
        # --------------------------------------------------

        known_normal, normal_reason = (
            self._is_known_normal_traffic(
                flow_info
            )
        )

        # --------------------------------------------------
        # Default decision
        # --------------------------------------------------

        decision = "NORMAL"
        action = "ALLOW"

        reason = (
            "Traffic appears normal."
        )

        # ==================================================
        # CASE 1: LOW ML PROBABILITY
        # ==================================================

        if probability < 0.70:

            decision = "NORMAL"
            action = "ALLOW"

            reason = (
                "ML attack probability is below "
                "the suspicion threshold."
            )

        # ==================================================
        # CASE 2: KNOWN NORMAL DNS / DISCOVERY TRAFFIC
        # ==================================================

        elif known_normal:

            # Small normal traffic should not be treated
            # as an attack only because the ML model is unsure.

            low_volume = (
                packets < 50
                and bytes_count < 10000
            )

            if low_volume:

                decision = "NORMAL"
                action = "ALLOW"

                reason = (
                    f"{normal_reason} detected with low "
                    "traffic volume. ML suspicion alone "
                    "is not sufficient to confirm an attack."
                )

            else:

                # Known protocols can still become suspicious
                # if their traffic volume becomes unusually high.

                if (
                    probability >= 0.90
                    and packets >= 100
                    and bytes_count >= 50000
                    and suspicious_flows >= 5
                ):

                    decision = "CONFIRMED_ATTACK"
                    action = "ALERT"

                    reason = (
                        f"{normal_reason} shows unusually "
                        "high traffic volume together with "
                        "repeated high-confidence ML detections."
                    )

                else:

                    decision = "SUSPICIOUS"
                    action = "MONITOR"

                    reason = (
                        f"{normal_reason} has elevated ML "
                        "suspicion, but there is not enough "
                        "traffic evidence to confirm an attack."
                    )

        # ==================================================
        # CASE 3: OTHER TRAFFIC
        # ==================================================

        else:

            # ----------------------------------------------
            # Strong attack evidence
            # ----------------------------------------------

            very_high_probability = (
                probability >= 0.90
            )

            repeated_activity = (
                suspicious_flows >= 5
            )

            high_packet_volume = (
                packets >= 100
            )

            high_byte_volume = (
                bytes_count >= 50000
            )

            many_destinations = (
                destinations >= 5
            )

            # ----------------------------------------------
            # Confirm attack only when multiple
            # independent signals agree.
            # ----------------------------------------------

            strong_attack_evidence = (
                very_high_probability
                and repeated_activity
                and (
                    high_packet_volume
                    or high_byte_volume
                    or many_destinations
                )
            )

            if strong_attack_evidence:

                decision = "CONFIRMED_ATTACK"
                action = "ALERT"

                reason = (
                    "High ML attack probability is supported "
                    "by repeated suspicious activity and "
                    "significant traffic context."
                )

            # ----------------------------------------------
            # Moderate suspicious activity
            # ----------------------------------------------

            elif (
                probability >= 0.80
                and suspicious_flows >= 3
            ):

                decision = "SUSPICIOUS"
                action = "MONITOR"

                reason = (
                    "Repeated suspicious traffic was detected, "
                    "but the available volume and context are "
                    "not sufficient to confirm an attack."
                )

            # ----------------------------------------------
            # Single high-confidence prediction
            # ----------------------------------------------

            elif probability >= 0.90:

                decision = "SUSPICIOUS"
                action = "MONITOR"

                reason = (
                    "The ML model reports high attack "
                    "probability, but there is not enough "
                    "repeated or high-volume evidence "
                    "to confirm an attack."
                )

            # ----------------------------------------------
            # Normal suspicious threshold
            # ----------------------------------------------

            else:

                decision = "SUSPICIOUS"
                action = "MONITOR"

                reason = (
                    "ML detected suspicious characteristics, "
                    "but there is not enough contextual evidence "
                    "to confirm an attack."
                )

        # --------------------------------------------------
        # Store decision
        # --------------------------------------------------

        result = {
            "agent_decision": decision,
            "recommended_action": action,
            "reason": reason,

            "attack_probability": probability,

            "packets": packets,
            "bytes": bytes_count,

            "suspicious_flows_30s": suspicious_flows,
            "destinations_30s": destinations,

            "protocol": protocol,

            "known_normal_traffic": known_normal,
            "normal_traffic_reason": normal_reason,

            "threat_engine_prediction": threat_prediction
        }

        self.decisions.append(result)

        return result