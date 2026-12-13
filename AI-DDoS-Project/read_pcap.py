from scapy.all import rdpcap
from src.live_feature_extractor import process_packet, extract_features, flows
packets = rdpcap("sample.pcap")
print("packets", len(packets))
flows.clear()
for p in packets:
    process_packet(p)
print("flows", len(flows))
for flow in flows.values():
    feats = extract_features(flow)
    print(type(feats), len(feats) if hasattr(feats, "__len__") else feats)
    break
