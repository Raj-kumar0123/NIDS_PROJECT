import time
import pandas as pd
import numpy as np
from collections import defaultdict
from scapy.all import sniff, IP, TCP, UDP

class LivePacketSniffer:
    def __init__(self):
        self.captured_packets = []
        self.flow_data = defaultdict(lambda: {
            'start_time': None,
            'last_time': None,
            'fwd_pkts': 0,
            'bwd_pkts': 0,
            'fwd_bytes': 0,
            'bwd_bytes': 0,
            'dst_port': 0,
            'protocol': 0
        })

    def _process_packet(self, packet):
        if IP in packet:
            curr_time = time.time()
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            proto = packet[IP].proto
            pkt_len = len(packet)

            dst_port = 0
            if TCP in packet:
                dst_port = packet[TCP].dport
            elif UDP in packet:
                dst_port = packet[UDP].dport

            flow_key = (src_ip, dst_ip, dst_port, proto)

            flow = self.flow_data[flow_key]
            if flow['start_time'] is None:
                flow['start_time'] = curr_time
            flow['last_time'] = curr_time
            flow['fwd_pkts'] += 1
            flow['fwd_bytes'] += pkt_len
            flow['dst_port'] = dst_port
            flow['protocol'] = proto

            packet_dict = {
                'timestamp': curr_time,
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'dst_port': dst_port,
                'protocol': proto,
                'length': pkt_len
            }
            self.captured_packets.append(packet_dict)

    def capture_packets(self, packet_count=50, timeout=10):
        self.captured_packets = []
        sniff(
            prn=self._process_packet,
            count=packet_count,
            timeout=timeout,
            store=False
        )
        return pd.DataFrame(self.captured_packets)

if __name__ == "__main__":
    sniffer = LivePacketSniffer()
    df_live = sniffer.capture_packets(packet_count=20, timeout=5)
    print("LIVE CAPTURE TEST SUCCESSFUL!")
    print(f"Captured Packets: {len(df_live)}")
    if not df_live.empty:
        print(df_live.head())