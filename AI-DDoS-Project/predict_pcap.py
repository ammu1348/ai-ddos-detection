import json, joblib, pandas as pd
from scapy.all import rdpcap
from src.live_feature_extractor import process_packet, extract_features, flows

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
flows.clear()
for p in rdpcap("sample.pcap"):
    process_packet(p)
rows = []
for flow in flows.values():
    feats = extract_features(flow)
    rows.append({RENAME.get(k, k): v for k, v in feats.items()})
features = json.load(open("models/aegis_features.json"))["features"]
X = pd.DataFrame(rows)[features]
model = joblib.load("models/aegis_xgboost_v2.pkl")
print("flows", len(X))
print("attack probability", model.predict_proba(X)[:, 1].tolist())
