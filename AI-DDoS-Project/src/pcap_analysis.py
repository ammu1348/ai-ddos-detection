"""PCAP -> flows -> model features. Same extractor as live capture."""
import os
import tempfile

RENAME = {
    "Total Length of Fwd Packets": "Fwd Packets Length Total",
    "Total Length of Bwd Packets": "Bwd Packets Length Total",
    "Min Packet Length": "Packet Length Min",
    "Max Packet Length": "Packet Length Max",
    "Average Packet Size": "Avg Packet Size",
    "Init_Win_bytes_forward": "Init Fwd Win Bytes",
    "Init_Win_bytes_backward": "Init Bwd Win Bytes",
    "act_data_pkt_fwd": "Fwd Act Data Packets",
    "min_seg_size_forward": "Fwd Seg Size Min",
}


def flows_from_pcap_bytes(data):
    """Return list of feature dicts (new 77-feature names) from PCAP bytes."""
    from scapy.all import rdpcap
    from src.live_feature_extractor import process_packet, extract_features, flows

    with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as tmp:
        tmp.write(data)
        path = tmp.name
    try:
        packets = rdpcap(path)
    finally:
        os.unlink(path)
    flows.clear()
    for packet in packets:
        process_packet(packet)
    rows = []
    for flow in flows.values():
        feats = extract_features(flow)
        rows.append({RENAME.get(k, k): v for k, v in feats.items()})
    return rows
