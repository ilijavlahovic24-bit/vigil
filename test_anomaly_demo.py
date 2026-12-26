# test_anomaly_demo.py
"""
Simulates attacks without needing live traffic.
Uses synthetic packets and shows which detectors trigger.
"""
import random
from core.packet import Packet
from anomaly.detector import AnomalyDetector
from anomaly.detectors import TCP_SYN, TCP_ACK


def make_packet(ts, src_ip="10.0.0.5", dst_ip="8.8.8.8",
                dst_port=80, ip_proto=6, tcp_flags=TCP_SYN,
                app_proto=None, app_data=None, ip_len=60):
    p = Packet(timestamp=ts)
    p.src_ip = src_ip
    p.dst_ip = dst_ip
    p.dst_port = dst_port
    p.src_port = 40000
    p.ip_proto = ip_proto
    p.tcp_flags = tcp_flags
    p.payload = b""
    p.app_proto = app_proto
    p.app_data = app_data or {}
    p.ip_len = ip_len
    return p


def run_scenario(name, packets):
    print(f"\n{'='*70}")
    print(f"SCENARIO: {name}")
    print('='*70)
    detector = AnomalyDetector(
        is_home_net_fn=lambda ip: ip and ip.startswith("10.0."),
        enable_statistical=False,
    )
    alerts = []
    for pkt in packets:
        alerts.extend(detector.process(pkt))
    if not alerts:
        print("  (no alerts)")
    for a in alerts:
        print(f"  🚨 [{a.severity}] {a.detector}: {a.description}")
    return alerts


# Scenario 1: Port scan
print("Simulating port scan...")
packets = []
ts = 1000.0
for port in range(1, 25):   # 24 ports — enough for port scan
    packets.append(make_packet(ts, dst_port=port))
    ts += 0.1
run_scenario("Port scan (nmap -sS)", packets)


# Scenario 2: SYN flood
print("Simulating SYN flood...")
packets = []
ts = 2000.0
for i in range(100):
    packets.append(make_packet(ts, dst_port=80, tcp_flags=TCP_SYN))
    ts += 0.05
run_scenario("SYN flood", packets)


# Scenario 3: DNS tunneling
print("Simulating DNS tunneling...")
packets = []
ts = 3000.0
for i in range(15):
    # Encoded payload in the query name
    payload = "A" * 80 + f".{i}.evil.com"
    packets.append(make_packet(
        ts, ip_proto=17, dst_port=53, app_proto="DNS",
        app_data={"qname": payload, "qtype_name": "TXT", "is_response": False},
    ))
    ts += 1.0
run_scenario("DNS tunneling", packets)


# Scenario 4: Data exfiltration
print("Simulating exfiltration...")
packets = []
ts = 4000.0
for i in range(100):
    packets.append(make_packet(
        ts, dst_ip="185.220.101.5", dst_port=443,
        tcp_flags=TCP_ACK | 0x08,   # ACK + PSH — established connection with data
        ip_len=150000,
    ))
    ts += random.uniform(0.05, 0.3)
run_scenario("Data exfiltration", packets)


# Scenario 5: Beaconing (C2)
print("Simulating beaconing...")
packets = []
ts = 5000.0
for i in range(10):
    packets.append(make_packet(ts, dst_ip="6.6.6.6", dst_port=443))
    ts += 60.0   # exactly every 60s
run_scenario("Beaconing (C2)", packets)


# Scenario 6: Normal traffic (must not alert)
print("Simulating normal traffic...")
packets = []
ts = 6000.0
for i in range(10):
    packets.append(make_packet(ts, dst_port=443, tcp_flags=TCP_SYN))
    ts += 0.5
    packets.append(make_packet(ts, dst_port=443, tcp_flags=TCP_SYN | TCP_ACK))
    ts += 0.5
run_scenario("Normal HTTPS traffic", packets)