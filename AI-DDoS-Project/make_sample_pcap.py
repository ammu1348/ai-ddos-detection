from scapy.all import IP, TCP, UDP, wrpcap
packets = []
for i in range(50):
    packets.append(IP(src="192.168.1.10", dst="192.168.1.20") / TCP(sport=12345, dport=80, flags="S"))
for i in range(20):
    packets.append(IP(src="192.168.1.10", dst="192.168.1.20") / UDP(sport=12346, dport=53))
wrpcap("sample.pcap", packets)
print("sample.pcap ready", len(packets), "packets")
