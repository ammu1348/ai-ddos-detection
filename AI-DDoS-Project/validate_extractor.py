"""Validate the flow extractor against hand-computed values.

Builds a synthetic PCAP where every packet is known, runs the same
extractor the app uses, and checks the extracted features against
values computed by hand from the packet list. This catches unit
mistakes (seconds vs microseconds), direction mistakes and counting
mistakes without needing CICFlowMeter installed.

Run: python validate_extractor.py
"""
import io
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from scapy.all import IP, TCP, UDP, Raw, wrpcap

from src.pcap_analysis import flows_from_pcap_bytes

CLIENT = "192.168.1.10"
SERVER = "192.168.1.20"


def tcp_packet(src, dst, sport, dport, flags, payload_len, when, win=64240):
    pkt = IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags, window=win)
    if payload_len:
        pkt = pkt / Raw(b"A" * payload_len)
    pkt.time = when
    return pkt


def build_tcp_flow():
    """One TCP flow, client -> server, known sizes and times.

    t=0.0 SYN            (no payload)
    t=0.1 SYN-ACK        (no payload)
    t=0.2 ACK + 100 byte payload
    t=0.5 ACK + 200 byte payload
    t=1.0 server reply + 300 byte payload
    t=1.5 FIN
    Duration = 1.5 s. Fwd packets = 5 (SYN, ACK100, ACK200, FIN = 4?
    count below from the list itself).
    """
    packets = [
        tcp_packet(CLIENT, SERVER, 50000, 80, "S", 0, 0.0),
        tcp_packet(SERVER, CLIENT, 80, 50000, "SA", 0, 0.1),
        tcp_packet(CLIENT, SERVER, 50000, 80, "PA", 100, 0.2),
        tcp_packet(CLIENT, SERVER, 50000, 80, "PA", 200, 0.5),
        tcp_packet(SERVER, CLIENT, 80, 50000, "PA", 300, 1.0),
        tcp_packet(CLIENT, SERVER, 50000, 80, "FA", 0, 1.5),
    ]
    return packets


def build_udp_flow():
    packets = []
    for i in range(10):
        pkt = IP(src=CLIENT, dst=SERVER) / UDP(sport=40000, dport=53) / Raw(b"B" * 50)
        pkt.time = 2.0 + i * 0.1
        packets.append(pkt)
    return packets


def to_bytes(packets):
    import os, tempfile; fd, path = tempfile.mkstemp(suffix=".pcap"); os.close(fd); buf = path
    wrpcap(buf, packets)
    return open(path, "rb").read()


def check(name, got, expected, tol=1e-6):
    ok = got is not None and abs(float(got) - float(expected)) <= tol
    print(f"{'PASS' if ok else 'FAIL'}  {name}: got {got}, expected {expected}")
    return ok


def main():
    results = []

    rows = flows_from_pcap_bytes(to_bytes(build_tcp_flow()))
    print(f"TCP flow rows: {len(rows)}")
    if rows:
        r = rows[0]
        for k in sorted(r):
            print(f"  {k} = {r[k]}")
        # Hand-computed from the packet list above.
        # IP+TCP header = 40 bytes per packet (no options).
        fwd_sizes = [40, 140, 240, 40]      # SYN, +100, +200, FIN
        bwd_sizes = [40, 340]               # SYN-ACK, +300
        results.append(check("Total Fwd Packets", r.get("Total Fwd Packets"), 4))
        results.append(check("Total Backward Packets", r.get("Total Backward Packets"), 2))
        results.append(check("Fwd Packets Length Total",
                             r.get("Fwd Packets Length Total"), sum(fwd_sizes)))
        results.append(check("Bwd Packets Length Total",
                             r.get("Bwd Packets Length Total"), sum(bwd_sizes)))
        dur = r.get("Flow Duration")
        print(f"  Flow Duration raw = {dur} (1.5 s = 1500000 us if CIC units)")
        results.append(check("Flow Duration (microseconds)", dur, 1500000, tol=1))

    rows = flows_from_pcap_bytes(to_bytes(build_udp_flow()))
    print(f"UDP flow rows: {len(rows)}")
    if rows:
        r = rows[0]
        results.append(check("UDP Total Fwd Packets", r.get("Total Fwd Packets"), 10))
        print(f"  UDP Flow Duration raw = {r.get('Flow Duration')}")

    print(f"\n{sum(results)}/{len(results)} checks passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
