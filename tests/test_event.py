# tests/test_event.py
import json
from siem.event import (
    Event, Severity, NetworkContext,
    event_from_detection, event_from_anomaly,
    severity_from_priority, _extract_mitre,
)
from siem.enrichment import enrich_event
from core.packet import Packet
from signatures.engine import Detection
from anomaly.detectors import AnomalyAlert


def make_packet(ts=1000.0, src_ip="10.0.0.5", dst_ip="8.8.8.8",
                src_port=40000, dst_port=80, ip_proto=6,
                app_proto="HTTP", payload=b"GET / HTTP/1.1\r\n"):
    p = Packet(timestamp=ts)
    p.src_ip = src_ip; p.dst_ip = dst_ip
    p.src_port = src_port; p.dst_port = dst_port
    p.ip_proto = ip_proto
    p.app_proto = app_proto
    p.payload = payload
    return p


# --- Severity ---

def test_severity_ordering():
    assert Severity.CRITICAL > Severity.HIGH
    assert Severity.HIGH > Severity.MEDIUM
    assert Severity.MEDIUM > Severity.LOW
    assert Severity.LOW < Severity.CRITICAL
    assert Severity.HIGH >= Severity.HIGH

def test_severity_from_priority():
    assert severity_from_priority(1) == Severity.CRITICAL
    assert severity_from_priority(2) == Severity.HIGH
    assert severity_from_priority(3) == Severity.MEDIUM
    assert severity_from_priority(4) == Severity.LOW
    assert severity_from_priority(99) == Severity.MEDIUM   # fallback

def test_severity_from_string():
    assert Severity.from_string("high") == Severity.HIGH
    assert Severity.from_string("CRITICAL") == Severity.CRITICAL


# --- Event construction ---

def test_event_default_id_unique():
    e1 = Event()
    e2 = Event()
    assert e1.id != e2.id

def test_event_to_dict_serializable():
    e = Event(
        timestamp=1000.0,
        event_type="signature",
        severity=Severity.HIGH,
        source="sig:123",
        category="exploit",
        network=NetworkContext(src_ip="10.0.0.5", dst_ip="8.8.8.8",
                              src_port=1234, dst_port=80,
                              protocol="tcp", app_proto="HTTP"),
        description="SQL injection",
        mitre_ids=["T1190"],
        tags=["sqli", "http"],
        raw={"rule_sid": 123},
    )
    d = e.to_dict()
    # Serijalizacija
    js = json.dumps(d)
    parsed = json.loads(js)
    assert parsed["severity"] == "HIGH"
    assert parsed["network"]["src_ip"] == "10.0.0.5"
    assert parsed["mitre_ids"] == ["T1190"]
    assert "id" in parsed


# --- Detekcija -> Event ---

def test_event_from_detection():
    det = Detection(
        rule_sid=1000001,
        rule_msg="SQLi in URI",
        action="alert",
        priority=1,
        classtype="web-application-attack",
        src_ip="10.0.0.5", dst_ip="93.184.216.34",
        src_port=40000, dst_port=80,
        timestamp=1000.0,
        packet=make_packet(),
        tags=["web-application-attack", "http"],
    )
    ev = event_from_detection(det)
    assert ev.event_type == "signature"
    assert ev.severity == Severity.CRITICAL   # priority 1
    assert ev.source == "sig:1000001"
    assert ev.category == "exploit"
    assert ev.network.src_ip == "10.0.0.5"
    assert ev.network.app_proto == "HTTP"
    assert ev.raw["rule_sid"] == 1000001
    assert "payload_preview" in ev.raw


def test_event_from_anomaly():
    pkt = make_packet(ip_proto=6)
    alert = AnomalyAlert(
        detector="port_scan",
        severity="MEDIUM",
        src_ip="10.0.0.5", dst_ip="8.8.8.8",
        timestamp=1000.0,
        description="Port scan 24 ports",
        metric_value=24.0, metric_threshold=15.0,
        packet=pkt,
        tags=["recon", "mitre:T1046"],
    )
    ev = event_from_anomaly(alert)
    assert ev.event_type == "anomaly"
    assert ev.severity == Severity.MEDIUM
    assert ev.source == "anomaly:port_scan"
    assert ev.category == "recon"
    assert ev.mitre_ids == ["T1046"]
    assert "recon" in ev.tags
    assert "mitre:T1046" not in ev.tags   # izdvojeno u mitre_ids
    assert ev.raw["metric_value"] == 24.0


# --- Dedup key ---

def test_dedup_key_stable():
    pkt = make_packet()
    det1 = Detection(
        rule_sid=1, rule_msg="x", action="alert", priority=2,
        classtype="web-application-attack",
        src_ip="10.0.0.5", dst_ip="8.8.8.8",
        src_port=40000, dst_port=80, timestamp=1000.0,
        packet=pkt, tags=[],
    )
    det2 = Detection(
        rule_sid=1, rule_msg="x", action="alert", priority=2,
        classtype="web-application-attack",
        src_ip="10.0.0.5", dst_ip="8.8.8.8",
        src_port=55555, dst_port=80, timestamp=2000.0,   # drugo vreme, drugi port
        packet=pkt, tags=[],
    )
    e1 = event_from_detection(det1)
    e2 = event_from_detection(det2)
    # Isti source/category/src_ip/dst_ip -> isti dedup key
    assert e1.dedup_key() == e2.dedup_key()
    # Ali različiti UUID
    assert e1.id != e2.id


# --- Enrichment ---

def test_enrichment_geoip():
    ev = Event(
        network=NetworkContext(src_ip="8.8.8.8", dst_ip="185.220.101.5"),
        timestamp=1000.0,
    )
    enrich_event(ev)
    assert "geoip" in ev.metadata
    assert ev.metadata["geoip"]["src"]["country"] == "US"
    assert ev.metadata["geoip"]["dst"]["country"] == "DE"

def test_enrichment_threat_intel():
    ev = Event(
        network=NetworkContext(src_ip="10.0.0.5", dst_ip="6.6.6.6"),
        timestamp=1000.0,
    )
    enrich_event(ev)
    assert "threat_intel" in ev.metadata
    assert ev.metadata["threat_intel"]["threat"] == "c2_beacon"
    assert ev.metadata.get("severity_boosted") is True


# --- MITRE extraction ---

def test_extract_mitre():
    assert _extract_mitre(["recon", "mitre:T1046", "mitre:T1190", "foo"]) == [
        "T1046", "T1190"
    ]
    assert _extract_mitre([]) == []