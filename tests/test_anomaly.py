# tests/test_anomaly.py
import time
from core.packet import Packet
from anomaly.window import SlidingWindow
from anomaly.baseline import Baseline
from anomaly.detectors import (
    PortScanDetector, SynFloodDetector, DnsTunnelingDetector,
    ExfiltrationDetector, BeaconingDetector, TCP_SYN, TCP_ACK,
)


def make_packet(ts, src_ip="10.0.0.1", dst_ip="8.8.8.8",
                dst_port=80, ip_proto=6, tcp_flags=TCP_SYN,
                payload=b"", app_proto=None, app_data=None, ip_len=None):
    p = Packet(timestamp=ts)
    p.src_ip = src_ip
    p.dst_ip = dst_ip
    p.dst_port = dst_port
    p.src_port = 40000
    p.ip_proto = ip_proto
    p.tcp_flags = tcp_flags
    p.payload = payload
    p.app_proto = app_proto
    p.app_data = app_data or {}
    p.ip_len = ip_len or (len(payload) + 40)
    return p


# --- SlidingWindow ---

def test_sliding_window_basic():
    w = SlidingWindow(10.0)
    w.add(100.0, "a")
    w.add(105.0, "b")
    w.add(111.0, "c")   # prune: 100.0 je van (111-10=101), 105 ostaje
    assert w.count() == 2
    assert w.all() == ["b", "c"]

def test_sliding_window_empty():
    w = SlidingWindow(10.0)
    assert w.count() == 0


# --- Baseline ---

def test_baseline_warmup():
    b = Baseline(alpha=0.2, min_samples=10)
    for i in range(5):
        b.update("key", 100.0)
    # Nije warmup (samo 5 < 10)
    assert b.z_score("key", 100.0) is None
    for i in range(10):
        b.update("key", 100.0)
    # Sad je warmup
    assert b.z_score("key", 100.0) is not None

def test_baseline_detects_outlier():
    b = Baseline(alpha=0.2, min_samples=5)
    for i in range(30):
        b.update("k", 100.0 + (i % 3))  # mali šum
    z = b.z_score("k", 1000.0)
    assert z is not None and z > 3.0

def test_baseline_normal_value_low_z():
    b = Baseline(alpha=0.2, min_samples=5)
    for i in range(30):
        b.update("k", 100.0 + (i % 3))
    z = b.z_score("k", 100.0)
    assert z is not None and abs(z) < 3.0


# --- Port scan ---

def test_port_scan_detected():
    det = PortScanDetector(window_sec=60, threshold=15)
    ts = 1000.0
    alert = None
    for port in range(1, 20):
        pkt = make_packet(ts, dst_port=port)
        alert = det.process(pkt)
        if alert:
            break
    assert alert is not None
    assert alert.detector == "port_scan"
    assert alert.metric_value >= 15

def test_port_scan_no_alert_small():
    det = PortScanDetector(window_sec=60, threshold=15)
    for port in range(1, 5):
        pkt = make_packet(1000.0, dst_port=port)
        assert det.process(pkt) is None


# --- SYN flood ---

def test_syn_flood_detected():
    det = SynFloodDetector(window_sec=10, threshold=20)
    alert = None
    for i in range(50):
        pkt = make_packet(1000.0 + i * 0.1, tcp_flags=TCP_SYN)
        alert = det.process(pkt)
        if alert:
            break
    assert alert is not None
    assert alert.detector == "syn_flood"

def test_syn_ack_not_triggering():
    det = SynFloodDetector(window_sec=10, threshold=20)
    # SYN+ACK isn't SYN-only
    for i in range(100):
        pkt = make_packet(1000.0 + i * 0.1, tcp_flags=TCP_SYN | TCP_ACK)
        assert det.process(pkt) is None


# --- DNS tunneling ---

def test_dns_tunneling_long_qname():
    det = DnsTunnelingDetector(qname_len_threshold=60)
    long_q = "a" * 70 + ".evil.com"
    pkt = make_packet(
        1000.0, ip_proto=17, dst_port=53,
        app_proto="DNS",
        app_data={"qname": long_q, "qtype_name": "A", "is_response": False},
    )
    alert = det.process(pkt)
    assert alert is not None
    assert alert.detector == "dns_tunneling"

def test_dns_tunneling_many_txt():
    det = DnsTunnelingDetector(txt_count_threshold=5)
    alert = None
    for i in range(10):
        pkt = make_packet(
            1000.0 + i * 0.5, ip_proto=17, dst_port=53,
            app_proto="DNS",
            app_data={"qname": f"q{i}.evil.com", "qtype_name": "TXT",
                      "is_response": False},
        )
        alert = det.process(pkt)
        if alert:
            break
    assert alert is not None

def test_dns_normal_no_alert():
    det = DnsTunnelingDetector()
    pkt = make_packet(
        1000.0, ip_proto=17, dst_port=53,
        app_proto="DNS",
        app_data={"qname": "example.com", "qtype_name": "A", "is_response": False},
    )
    assert det.process(pkt) is None


# --- Exfiltration ---

def test_exfiltration_detected():
    det = ExfiltrationDetector(
        is_home_net_fn=lambda ip: ip.startswith("10.0."),
        window_sec=60, bytes_threshold=1000,
    )
    alert = None
    for i in range(20):
        pkt = make_packet(
            1000.0 + i * 0.1,
            src_ip="10.0.0.5", dst_ip="8.8.8.8",
            ip_len=100,
        )
        alert = det.process(pkt)
        if alert:
            break
    assert alert is not None
    assert alert.detector == "data_exfiltration"

def test_exfiltration_internal_traffic_ignored():
    det = ExfiltrationDetector(
        is_home_net_fn=lambda ip: ip.startswith("10.0."),
        bytes_threshold=100,
    )
    for i in range(100):
        # dst je isto u HOME_NET — ne treba da alarmira
        pkt = make_packet(1000.0 + i * 0.1, src_ip="10.0.0.5",
                          dst_ip="10.0.0.10", ip_len=100)
        assert det.process(pkt) is None


# --- Beaconing ---

def test_beaconing_detected():
    det = BeaconingDetector(min_samples=5, max_cv=0.2)
    alert = None
    for i in range(10):
        pkt = make_packet(1000.0 + i * 60.0, src_ip="10.0.0.5", dst_ip="6.6.6.6")
        alert = det.process(pkt)
        if alert:
            break
    assert alert is not None
    assert alert.detector == "beaconing"

def test_beaconing_random_intervals_no_alert():
    det = BeaconingDetector(min_samples=5, max_cv=0.2)
    intervals = [30, 5, 120, 15, 60, 3, 90, 10]
    t = 1000.0
    for iat in intervals:
        t += iat
        pkt = make_packet(t, src_ip="10.0.0.5", dst_ip="6.6.6.6")
        assert det.process(pkt) is None