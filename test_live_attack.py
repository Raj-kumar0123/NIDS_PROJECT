import time
import socket
import random
from scapy.all import IP, TCP, UDP, Raw, send

print("=" * 60)
print("🚨 NETSENTRY LIVE ATTACK GENERATOR")
print("   Simulating Live PortScan, Brute Force & Anomaly Floods")
print("=" * 60)

# Local IP address find karo
hostname = socket.gethostname()
local_ip = socket.gethostbyname(hostname)
print(f"Targeting Local Network Interface IP: {local_ip}\n")

attack_types = [
    "PortScan",
    "SSH/FTP Brute Force",
    "SYN Flood DoS",
    "Zero-Day Anomaly"
]

try:
    count = 1
    while True:
        chosen_attack = random.choice(attack_types)
        print(f"[{count}] Generating Live Threat Pattern: {chosen_attack} -> {local_ip}")

        if chosen_attack == "PortScan":
            # Rapid sweeping across multiple target ports
            for port in [21, 22, 80, 443, 3306, 8080, 1433]:
                pkt = IP(dst=local_ip)/TCP(dport=port, flags="S")
                send(pkt, verbose=False)
                
        elif chosen_attack == "SSH/FTP Brute Force":
            # Repeated high-frequency burst on Port 22 / 21
            for _ in range(15):
                pkt = IP(dst=local_ip)/TCP(dport=22, flags="S")/Raw(load="USER root PASS 123456\n")
                send(pkt, verbose=False)

        elif chosen_attack == "SYN Flood DoS":
            # Heavy burst of SYN packets on Web Port 80
            for _ in range(25):
                pkt = IP(dst=local_ip)/TCP(dport=80, flags="S")/Raw(load="X"*500)
                send(pkt, verbose=False)

        elif chosen_attack == "Zero-Day Anomaly":
            # Extreme unusual payload and non-standard ports to trigger Isolation Forest
            for _ in range(10):
                pkt = IP(dst=local_ip)/UDP(dport=65432)/Raw(load="MALICIOUS_ANOMALY_PAYLOAD"*30)
                send(pkt, verbose=False)

        print("   -> Packets sent! Waiting 3 seconds...\n")
        time.sleep(3)
        count += 1

except KeyboardInterrupt:
    print("\n🛑 Attack simulation stopped.")