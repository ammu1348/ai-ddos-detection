import json
from scapy.all import rdpcap
from src.live_feature_extractor import process_packet, extract_features, flows
flows.clear()
for p in rdpcap("sample.pcap"):
    process_packet(p)
feats = extract_features(next(iter(flows.values())))
new = json.load(open("models/aegis_features.json"))["features"]
print("pcap only:", [k for k in feats if k not in new])
print("model only:", [k for k in new if k not in feats])
