from scapy.all import sniff, IP, TCP, UDP
from collections import defaultdict
import numpy as np
import time


# ============================================================
# AEGIS AI OVERWATCH
# LIVE FEATURE EXTRACTION MODULE
# ============================================================

ACTIVE_IDLE_GAP = 1.0

# Global flow storage
flows = {}


# ============================================================
# FLOW KEY
# ============================================================

def get_flow_key(packet):
    if IP not in packet:
        return None

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst

    if TCP in packet:
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
        protocol = 6

    elif UDP in packet:
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport
        protocol = 17

    else:
        src_port = 0
        dst_port = 0
        protocol = packet[IP].proto

    endpoint1 = (src_ip, src_port)
    endpoint2 = (dst_ip, dst_port)

    if endpoint1 <= endpoint2:
        return (
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            protocol
        )
    else:
        return (
            dst_ip,
            dst_port,
            src_ip,
            src_port,
            protocol
        )


# ============================================================
# CREATE EMPTY FLOW
# ============================================================

def create_flow(packet, timestamp):

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst

    if TCP in packet:
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
        protocol = 6

    elif UDP in packet:
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport
        protocol = 17

    else:
        src_port = 0
        dst_port = 0
        protocol = packet[IP].proto

    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,

        "start_time": timestamp,
        "end_time": timestamp,

        "fwd_sizes": [],
        "bwd_sizes": [],

        "fwd_times": [],
        "bwd_times": [],

        "fwd_header_lengths": [],
        "bwd_header_lengths": [],

        "fwd_payloads": [],
        "bwd_payloads": [],

        "fwd_tcp_windows": [],
        "bwd_tcp_windows": [],

        "flags": {
            "FIN": 0,
            "SYN": 0,
            "RST": 0,
            "PSH": 0,
            "ACK": 0,
            "URG": 0,
            "CWE": 0,
            "ECE": 0
        }
    }


# ============================================================
# PROCESS PACKET
# ============================================================

def process_packet(packet):

    if IP not in packet:
        return

    key = get_flow_key(packet)

    if key is None:
        return

    timestamp = float(packet.time)

    if key not in flows:
        flows[key] = create_flow(packet, timestamp)

    flow = flows[key]

    flow["end_time"] = timestamp

    src_ip = packet[IP].src

    # --------------------------------------------------------
    # Determine direction
    # --------------------------------------------------------

    if src_ip == flow["src_ip"]:
        direction = "fwd"
    else:
        direction = "bwd"

    packet_length = len(packet)

    # --------------------------------------------------------
    # IP header length
    # --------------------------------------------------------

    ip_header_length = packet[IP].ihl * 4

    # --------------------------------------------------------
    # Transport header + payload
    # --------------------------------------------------------

    if TCP in packet:

        transport_header_length = packet[TCP].dataofs * 4

        payload_length = max(
            0,
            packet_length
            - ip_header_length
            - transport_header_length
        )

        window = packet[TCP].window

        if direction == "fwd":
            flow["fwd_tcp_windows"].append(window)
        else:
            flow["bwd_tcp_windows"].append(window)

        # TCP flags
        flags = packet[TCP].flags

        if flags & 0x01:
            flow["flags"]["FIN"] += 1

        if flags & 0x02:
            flow["flags"]["SYN"] += 1

        if flags & 0x04:
            flow["flags"]["RST"] += 1

        if flags & 0x08:
            flow["flags"]["PSH"] += 1

        if flags & 0x10:
            flow["flags"]["ACK"] += 1

        if flags & 0x20:
            flow["flags"]["URG"] += 1

        if flags & 0x80:
            flow["flags"]["CWE"] += 1

        if flags & 0x40:
            flow["flags"]["ECE"] += 1

        header_length = (
            ip_header_length +
            transport_header_length
        )

    else:

        payload_length = max(
            0,
            packet_length - ip_header_length
        )

        header_length = ip_header_length

    # --------------------------------------------------------
    # Store direction information
    # --------------------------------------------------------

    if direction == "fwd":

        flow["fwd_sizes"].append(packet_length)
        flow["fwd_times"].append(timestamp)
        flow["fwd_header_lengths"].append(header_length)
        flow["fwd_payloads"].append(payload_length)

    else:

        flow["bwd_sizes"].append(packet_length)
        flow["bwd_times"].append(timestamp)
        flow["bwd_header_lengths"].append(header_length)
        flow["bwd_payloads"].append(payload_length)


# ============================================================
# STATISTICS
# ============================================================

def safe_mean(values):
    return float(np.mean(values)) if values else 0.0


def safe_std(values):
    return float(np.std(values)) if values else 0.0


def safe_max(values):
    return float(np.max(values)) if values else 0.0


def safe_min(values):
    return float(np.min(values)) if values else 0.0


def calculate_iat(times):

    if len(times) < 2:
        return [0.0]

    times = sorted(times)

    return [
        (times[i] - times[i - 1]) * 1_000_000
        for i in range(1, len(times))
    ]


# ============================================================
# ACTIVE / IDLE
# ============================================================

def calculate_active_idle(times):

    if len(times) < 2:
        return [0.0], [0.0]

    times = sorted(times)

    gaps = [
        times[i] - times[i - 1]
        for i in range(1, len(times))
    ]

    active_periods = []
    idle_periods = []

    current_active = 0.0

    for gap in gaps:

        if gap <= ACTIVE_IDLE_GAP:

            current_active += gap

        else:

            if current_active > 0:
                active_periods.append(
                    current_active * 1_000_000
                )

            idle_periods.append(
                gap * 1_000_000
            )

            current_active = 0.0

    if current_active > 0:
        active_periods.append(
            current_active * 1_000_000
        )

    if not active_periods:
        active_periods = [0.0]

    if not idle_periods:
        idle_periods = [0.0]

    return active_periods, idle_periods


# ============================================================
# BULK RATE
# ============================================================

def calculate_bulk_rate(sizes, times):

    if len(sizes) < 4 or len(times) < 4:
        return 0.0

    duration = (
        max(times) - min(times)
    ) * 1_000_000

    if duration <= 0:
        return 0.0

    return (
        sum(sizes) / duration
    ) * 1_000_000


# ============================================================
# FEATURE EXTRACTION
# ============================================================

def extract_features(flow):

    fwd_sizes = flow["fwd_sizes"]
    bwd_sizes = flow["bwd_sizes"]

    all_sizes = fwd_sizes + bwd_sizes

    fwd_times = flow["fwd_times"]
    bwd_times = flow["bwd_times"]

    all_times = fwd_times + bwd_times

    fwd_payloads = flow["fwd_payloads"]
    bwd_payloads = flow["bwd_payloads"]

    # --------------------------------------------------------
    # Duration
    # --------------------------------------------------------

    duration_seconds = max(
        0.0,
        flow["end_time"] - flow["start_time"]
    )

    duration_microseconds = (
        duration_seconds * 1_000_000
    )

    duration_safe = max(
        duration_seconds,
        0.001
    )

    # --------------------------------------------------------
    # IAT
    # --------------------------------------------------------

    all_iat = calculate_iat(all_times)
    fwd_iat = calculate_iat(fwd_times)
    bwd_iat = calculate_iat(bwd_times)

    # --------------------------------------------------------
    # Active / Idle
    # --------------------------------------------------------

    active_periods, idle_periods = calculate_active_idle(
        all_times
    )

    # --------------------------------------------------------
    # Packet statistics
    # --------------------------------------------------------

    total_fwd_packets = len(fwd_sizes)
    total_bwd_packets = len(bwd_sizes)

    total_fwd_bytes = sum(fwd_sizes)
    total_bwd_bytes = sum(bwd_sizes)

    total_packets = (
        total_fwd_packets +
        total_bwd_packets
    )

    # --------------------------------------------------------
    # Flow rates
    # --------------------------------------------------------

    flow_bytes_per_second = (
        sum(all_sizes) / duration_safe
    )

    flow_packets_per_second = (
        total_packets / duration_safe
    )

    fwd_packets_per_second = (
        total_fwd_packets / duration_safe
    )

    bwd_packets_per_second = (
        total_bwd_packets / duration_safe
    )

    # --------------------------------------------------------
    # Initial windows
    # --------------------------------------------------------

    init_fwd_window = (
        flow["fwd_tcp_windows"][0]
        if flow["fwd_tcp_windows"]
        else 0
    )

    init_bwd_window = (
        flow["bwd_tcp_windows"][0]
        if flow["bwd_tcp_windows"]
        else 0
    )

    # --------------------------------------------------------
    # Minimum segment size
    # --------------------------------------------------------

    positive_fwd_payloads = [
        x for x in fwd_payloads if x > 0
    ]

    min_seg_size_forward = (
        min(positive_fwd_payloads)
        if positive_fwd_payloads
        else 0
    )

    # --------------------------------------------------------
    # Active / idle statistics
    # --------------------------------------------------------

    # --------------------------------------------------------
    # Subflow calculations
    # --------------------------------------------------------

    subflow_fwd_packets = (
        total_fwd_packets / max(1, len(fwd_times))
        * total_fwd_packets
        if total_fwd_packets > 0
        else 0
    )

    subflow_bwd_packets = (
        total_bwd_packets / max(1, len(bwd_times))
        * total_bwd_packets
        if total_bwd_packets > 0
        else 0
    )

    # Keep the actual packet counts for small live flows
    subflow_fwd_packets = float(total_fwd_packets)
    subflow_bwd_packets = float(total_bwd_packets)

    # --------------------------------------------------------
    # Feature dictionary
    # EXACTLY 81 FEATURES
    # --------------------------------------------------------

    features = {

        "Source Port": flow["src_port"],
        "Destination Port": flow["dst_port"],
        "Protocol": flow["protocol"],

        "Flow Duration": duration_microseconds,

        "Total Fwd Packets": total_fwd_packets,
        "Total Backward Packets": total_bwd_packets,

        "Total Length of Fwd Packets": total_fwd_bytes,
        "Total Length of Bwd Packets": total_bwd_bytes,

        "Fwd Packet Length Max": safe_max(fwd_sizes),
        "Fwd Packet Length Min": safe_min(fwd_sizes),
        "Fwd Packet Length Mean": safe_mean(fwd_sizes),
        "Fwd Packet Length Std": safe_std(fwd_sizes),

        "Bwd Packet Length Max": safe_max(bwd_sizes),
        "Bwd Packet Length Min": safe_min(bwd_sizes),
        "Bwd Packet Length Mean": safe_mean(bwd_sizes),
        "Bwd Packet Length Std": safe_std(bwd_sizes),

        "Flow Bytes/s": flow_bytes_per_second,
        "Flow Packets/s": flow_packets_per_second,

        "Flow IAT Mean": safe_mean(all_iat),
        "Flow IAT Std": safe_std(all_iat),
        "Flow IAT Max": safe_max(all_iat),
        "Flow IAT Min": safe_min(all_iat),

        "Fwd IAT Total": (
            sum(fwd_iat) if fwd_iat else 0.0
        ),
        "Fwd IAT Mean": safe_mean(fwd_iat),
        "Fwd IAT Std": safe_std(fwd_iat),
        "Fwd IAT Max": safe_max(fwd_iat),
        "Fwd IAT Min": safe_min(fwd_iat),

        "Bwd IAT Total": (
            sum(bwd_iat) if bwd_iat else 0.0
        ),
        "Bwd IAT Mean": safe_mean(bwd_iat),
        "Bwd IAT Std": safe_std(bwd_iat),
        "Bwd IAT Max": safe_max(bwd_iat),
        "Bwd IAT Min": safe_min(bwd_iat),

        "Fwd PSH Flags": (
            flow["flags"]["PSH"]
        ),
        "Bwd PSH Flags": 0,

        "Fwd URG Flags": (
            flow["flags"]["URG"]
        ),
        "Bwd URG Flags": 0,

        "Fwd Header Length": safe_mean(
            flow["fwd_header_lengths"]
        ),

        "Bwd Header Length": safe_mean(
            flow["bwd_header_lengths"]
        ),

        "Fwd Packets/s": fwd_packets_per_second,
        "Bwd Packets/s": bwd_packets_per_second,

        "Min Packet Length": safe_min(all_sizes),
        "Max Packet Length": safe_max(all_sizes),
        "Packet Length Mean": safe_mean(all_sizes),
        "Packet Length Std": safe_std(all_sizes),

        "Packet Length Variance": (
            safe_std(all_sizes) ** 2
        ),

        "FIN Flag Count": flow["flags"]["FIN"],
        "SYN Flag Count": flow["flags"]["SYN"],
        "RST Flag Count": flow["flags"]["RST"],
        "PSH Flag Count": flow["flags"]["PSH"],
        "ACK Flag Count": flow["flags"]["ACK"],
        "URG Flag Count": flow["flags"]["URG"],
        "CWE Flag Count": flow["flags"]["CWE"],
        "ECE Flag Count": flow["flags"]["ECE"],

        "Down/Up Ratio": (
            total_bwd_packets /
            max(1, total_fwd_packets)
        ),

        "Average Packet Size": safe_mean(all_sizes),

        "Avg Fwd Segment Size": safe_mean(
            fwd_payloads
        ),

        "Avg Bwd Segment Size": safe_mean(
            bwd_payloads
        ),

        "Fwd Header Length.1": safe_mean(
            flow["fwd_header_lengths"]
        ),

        "Fwd Avg Bytes/Bulk": (
            safe_mean(fwd_sizes)
            if len(fwd_sizes) >= 4
            else 0.0
        ),

        "Fwd Avg Packets/Bulk": (
            float(len(fwd_sizes))
            if len(fwd_sizes) >= 4
            else 0.0
        ),

        "Fwd Avg Bulk Rate": calculate_bulk_rate(
            fwd_sizes,
            fwd_times
        ),

        "Bwd Avg Bytes/Bulk": (
            safe_mean(bwd_sizes)
            if len(bwd_sizes) >= 4
            else 0.0
        ),

        "Bwd Avg Packets/Bulk": (
            float(len(bwd_sizes))
            if len(bwd_sizes) >= 4
            else 0.0
        ),

        "Bwd Avg Bulk Rate": calculate_bulk_rate(
            bwd_sizes,
            bwd_times
        ),

        "Subflow Fwd Packets": subflow_fwd_packets,
        "Subflow Fwd Bytes": float(total_fwd_bytes),

        "Subflow Bwd Packets": subflow_bwd_packets,
        "Subflow Bwd Bytes": float(total_bwd_bytes),

        "Init_Win_bytes_forward": init_fwd_window,
        "Init_Win_bytes_backward": init_bwd_window,

        "act_data_pkt_fwd": float(
            sum(
                1 for x in fwd_payloads
                if x > 0
            )
        ),

        "min_seg_size_forward": min_seg_size_forward,

        "Active Mean": safe_mean(active_periods),
        "Active Std": safe_std(active_periods),
        "Active Max": safe_max(active_periods),
        "Active Min": safe_min(active_periods),

        "Idle Mean": safe_mean(idle_periods),
        "Idle Std": safe_std(idle_periods),
        "Idle Max": safe_max(idle_periods),
        "Idle Min": safe_min(idle_periods),

        "Inbound": 1
    }

    return features


# ============================================================
# LIVE CAPTURE FUNCTION
# ============================================================

def capture_live_traffic(packet_count=100):

    # Clear old flows before every capture
    flows.clear()

    print("=" * 70)
    print("AEGIS AI OVERWATCH - LIVE FEATURE EXTRACTION")
    print("=" * 70)
    print()
    print(f"Capturing {packet_count} packets...")
    print("Open a website or refresh a page while capture is running.")
    print()

    sniff(
        count=packet_count,
        prn=process_packet,
        store=False
    )

    return flows


# ============================================================
# DISPLAY FLOWS
# ============================================================

def display_flows():

    print()
    print("=" * 70)
    print("CAPTURE COMPLETED")
    print("=" * 70)

    print(f"Total packets captured : "
          f"{sum(len(f['fwd_sizes']) + len(f['bwd_sizes']) for f in flows.values())}")

    print(f"Unique flows           : {len(flows)}")

    for index, flow in enumerate(flows.values(), start=1):

        print()
        print("-" * 70)
        print(f"FLOW {index}")

        print(
            f"{flow['src_ip']} : {flow['src_port']}"
            f"  <-->  "
            f"{flow['dst_ip']} : {flow['dst_port']}"
        )

        features = extract_features(flow)

        print()
        print(
            f"Flow Duration             : "
            f"{features['Flow Duration']} microseconds"
        )

        print(
            f"Total Fwd Packets         : "
            f"{features['Total Fwd Packets']}"
        )

        print(
            f"Total Backward Packets    : "
            f"{features['Total Backward Packets']}"
        )

        print(
            f"Total Fwd Bytes           : "
            f"{features['Total Length of Fwd Packets']}"
        )

        print(
            f"Total Bwd Bytes           : "
            f"{features['Total Length of Bwd Packets']}"
        )

        print(
            f"Flow Bytes/s              : "
            f"{features['Flow Bytes/s']}"
        )

        print(
            f"Flow Packets/s            : "
            f"{features['Flow Packets/s']}"
        )

        print(
            f"Packet Length Mean        : "
            f"{features['Packet Length Mean']}"
        )

        print(
            f"Packet Length Std         : "
            f"{features['Packet Length Std']}"
        )

        print(
            f"Flow IAT Mean             : "
            f"{features['Flow IAT Mean']}"
        )

        print(
            f"Flow IAT Std              : "
            f"{features['Flow IAT Std']}"
        )

        print(
            f"SYN Flags                 : "
            f"{features['SYN Flag Count']}"
        )

        print(
            f"ACK Flags                 : "
            f"{features['ACK Flag Count']}"
        )

        print(
            f"FIN Flags                 : "
            f"{features['FIN Flag Count']}"
        )

        print(
            f"RST Flags                 : "
            f"{features['RST Flag Count']}"
        )

        print(
            f"PSH Flags                 : "
            f"{features['PSH Flag Count']}"
        )

        print(
            f"Initial Fwd Window        : "
            f"{features['Init_Win_bytes_forward']}"
        )

        print(
            f"Initial Bwd Window        : "
            f"{features['Init_Win_bytes_backward']}"
        )

        print(
            f"Active Mean               : "
            f"{features['Active Mean']}"
        )

        print(
            f"Idle Mean                 : "
            f"{features['Idle Mean']}"
        )

        print(
            f"Fwd Bulk Rate             : "
            f"{features['Fwd Avg Bulk Rate']}"
        )

        print(
            f"Bwd Bulk Rate             : "
            f"{features['Bwd Avg Bulk Rate']}"
        )

        print(
            f"Subflow Fwd Packets       : "
            f"{features['Subflow Fwd Packets']}"
        )

        print(
            f"Subflow Bwd Packets       : "
            f"{features['Subflow Bwd Packets']}"
        )


# ============================================================
# MAIN
# IMPORTANT:
# This runs ONLY when this file is executed directly.
# It will NOT run when imported by predictor/validator.
# ============================================================

if __name__ == "__main__":

    capture_live_traffic(100)

    display_flows()

    print()
    print("=" * 70)
    print("LIVE FEATURE EXTRACTION COMPLETED")
    print("=" * 70)