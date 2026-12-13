import socket
import time
import random
import urllib.request

def generate_normal_traffic():
    print("Generating NORMAL traffic (HTTP GET to example.com)...")
    try:
        # Request a real website to generate normal TCP flows that hit the NIC
        urllib.request.urlopen("http://example.com", timeout=2).read()
    except Exception as e:
        pass

def generate_suspicious_traffic():
    print("Generating SUSPICIOUS traffic (UDP flood to external TEST-NET-2)...")
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # 198.51.100.1 is reserved TEST-NET-2. Packets route to gateway and drop,
        # but Scapy will capture them on the outgoing interface.
        target_ip = "198.51.100.1"
        for i in range(100):
            port = random.randint(1024, 65535)
            s.sendto(b"DEMO_ATTACK_PAYLOAD_" * 5, (target_ip, port))
        s.close()
    except Exception as e:
        pass

def main():
    print("="*50)
    print("AEGIS AI OVERWATCH - DEMO TRAFFIC GENERATOR")
    print("="*50)
    print("Use this to safely test the Live Security Feed.")
    print()
    
    while True:
        try:
            choice = input("Select Traffic Type (1 = Normal, 2 = Suspicious, Q = Quit): ").strip().lower()
            if choice == '1':
                for _ in range(5):
                    generate_normal_traffic()
                    time.sleep(0.5)
                print("Done.")
            elif choice == '2':
                generate_suspicious_traffic()
                print("Done. Check the Aegis Dashboard.")
            elif choice == 'q':
                break
            else:
                print("Invalid choice.")
        except KeyboardInterrupt:
            break

if __name__ == "__main__":
    main()
