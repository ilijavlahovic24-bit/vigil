"""
SIEM Event model - a single format for all detections.

All sources (signatures, anomalies) are translated into Event before entering the
aggregation / correlation / alerting / response. It allows everything
downstream works with one type, without knowledge of the source.
"""

from dataclasses import dataclass, field, asdict
from enum import IntEnum
from typing import Optional, List, Dict, Any
from uuid import uuid4
import json


# ---------------------------------------------------------------------------
# Severity — IntEnum with rank (0=lowest, 3=highest)
# ---------------------------------------------------------------------------

class Severity(IntEnum):
    LOW = 0
    MEDIUM = 1
    HIGH = 2
    CRITICAL = 3

    @property
    def name_str(self) -> str:
        return self.name   # "LOW", "MEDIUM", ...

    @classmethod
    def from_string(cls, s: str) -> "Severity":
        return cls[s.upper()]

    def to_json_value(self) -> str:
        return self.name


def severity_from_priority(priority: int) -> Severity:
    #Snort-style priority 1-4 -> Severity
    return {
        1: Severity.CRITICAL,
        2: Severity.HIGH,
        3: Severity.MEDIUM,
        4: Severity.LOW,
    }.get(priority, Severity.MEDIUM)


# ---------------------------------------------------------------------------
# Network context (nested)
# ---------------------------------------------------------------------------

@dataclass
class NetworkContext:
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: Optional[str] = None      # "tcp" | "udp" | "icmp"
    app_proto: Optional[str] = None     # "HTTP" | "DNS" | "TLS"

    def to_dict(self) -> Dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v is not None}


# ---------------------------------------------------------------------------
# Event
# ---------------------------------------------------------------------------

@dataclass
class Event:
    id: str = field(default_factory=lambda: str(uuid4()))
    timestamp: float = 0.0

    # Classification
    event_type: str = "detection"       # "signature" | "anomaly" | "incident" | "response" | "system"
    severity: Severity = Severity.MEDIUM
    source: str = ""                    # "sig:1000001" | "anomaly:port_scan"
    category: str = ""                  # "recon" | "exploit" | "exfil" | "c2" | "dos" | "malware" | "auth" | "lateral"

    # Network context (optional — eg system event no IP)
    network: Optional[NetworkContext] = None

    description: str = ""

    mitre_ids: List[str] = field(default_factory=list)

    tags: List[str] = field(default_factory=list)

    raw: Dict[str, Any] = field(default_factory=dict)

    metadata: Dict[str, Any] = field(default_factory=dict)

    # ------------------------------------------------------------------
    # Deduplication key - semantic key (without UUID and timestamp)
    # ------------------------------------------------------------------

    def dedup_key(self) -> str:
        #Two events with the same dedup_key in a short window = one event.
        n = self.network
        return "|".join([
            self.source,
            self.category,
            (n.src_ip if n else "") or "",
            (n.dst_ip if n else "") or "",
        ])

    # ------------------------------------------------------------------
    # Serialization
    # ------------------------------------------------------------------

    def to_dict(self) -> Dict[str, Any]:
        d = {
            "id": self.id,
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "severity": self.severity.to_json_value(),
            "source": self.source,
            "category": self.category,
            "description": self.description,
            "mitre_ids": list(self.mitre_ids),
            "tags": list(self.tags),
            "raw": self.raw,
            "metadata": self.metadata,
        }
        if self.network is not None:
            d["network"] = self.network.to_dict()
        else:
            d["network"] = None
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), default=str)

    def __repr__(self) -> str:
        n = self.network
        net_str = ""
        if n and n.src_ip:
            net_str = f" {n.src_ip} -> {n.dst_ip}"
        return (f"Event({self.event_type}, {self.severity.name}, "
                f"{self.source}{net_str}: {self.description[:60]})")


# ---------------------------------------------------------------------------
# Adapters: Detection / AnomalyAlert -> Event
# ---------------------------------------------------------------------------

def event_from_detection(det) -> Event:
    #Converts signatures.engine.Detection to Event
    proto = None
    app_proto = None
    if det.packet:
        proto = {6: "tcp", 17: "udp", 1: "icmp"}.get(det.packet.ip_proto)
        app_proto = det.packet.app_proto

    network = NetworkContext(
        src_ip=det.src_ip,
        dst_ip=det.dst_ip,
        src_port=det.src_port,
        dst_port=det.dst_port,
        protocol=proto,
        app_proto=app_proto,
    )

    severity = severity_from_priority(det.priority)

    # Classification: classtype -> category
    category = _classtype_to_category(det.classtype)

    # MITER IDs from tags (eg "mitre:T1190" -> "T1190")
    mitre_ids = _extract_mitre(det.tags)

    # Remove "mitre:..." from tags (already in mitre_ids)
    clean_tags = [t for t in det.tags if not t.startswith("mitre:")]

    raw = {
        "rule_sid": det.rule_sid,
        "rule_msg": det.rule_msg,
        "action": det.action,
        "priority": det.priority,
        "classtype": det.classtype,
    }
    # Packet preview (hex) — the first 64 bytes of the payload
    if det.packet and det.packet.payload:
        raw["payload_preview"] = det.packet.payload[:64].hex()

    return Event(
        timestamp=det.timestamp,
        event_type="signature",
        severity=severity,
        source=f"sig:{det.rule_sid}",
        category=category,
        network=network,
        description=det.rule_msg,
        mitre_ids=mitre_ids,
        tags=clean_tags,
        raw=raw,
    )


def event_from_anomaly(alert) -> Event:
    # Converts anomaly.detectors.AnomalyAlert to Event.
    proto = None
    app_proto = None
    if alert.packet:
        proto = {6: "tcp", 17: "udp", 1: "icmp"}.get(alert.packet.ip_proto)
        app_proto = alert.packet.app_proto

    network = NetworkContext(
        src_ip=alert.src_ip,
        dst_ip=alert.dst_ip,
        src_port=alert.packet.src_port if alert.packet else None,
        dst_port=alert.packet.dst_port if alert.packet else None,
        protocol=proto,
        app_proto=app_proto,
    )

    severity = Severity.from_string(alert.severity)

    category = _detector_to_category(alert.detector)
    mitre_ids = _extract_mitre(alert.tags)
    clean_tags = [t for t in alert.tags if not t.startswith("mitre:")]

    raw = {
        "detector": alert.detector,
        "metric_value": alert.metric_value,
        "metric_threshold": alert.metric_threshold,
    }

    return Event(
        timestamp=alert.timestamp,
        event_type="anomaly",
        severity=severity,
        source=f"anomaly:{alert.detector}",
        category=category,
        network=network,
        description=alert.description,
        mitre_ids=mitre_ids,
        tags=clean_tags,
        raw=raw,
    )


# ---------------------------------------------------------------------------
# Mapping helpers
# ---------------------------------------------------------------------------

_CLASSTYPE_TO_CATEGORY = {
    "web-application-attack": "exploit",
    "attempted-recon": "recon",
    "attempted-admin": "exploit",
    "attempted-user": "auth",
    "trojan-activity": "c2",
    "denial-of-service": "dos",
    "attempted-dos": "dos",
    "bad-unknown": "malware",
    "misc-activity": "other",
}


def _classtype_to_category(classtype: str) -> str:
    if not classtype:
        return "other"
    return _CLASSTYPE_TO_CATEGORY.get(classtype.lower(), "other")


_DETECTOR_TO_CATEGORY = {
    "port_scan": "recon",
    "syn_flood": "dos",
    "dns_tunneling": "exfil",
    "data_exfiltration": "exfil",
    "beaconing": "c2",
    "statistical_packet_rate": "dos",
    "statistical_dst_port_count": "recon",
}


def _detector_to_category(detector: str) -> str:
    return _DETECTOR_TO_CATEGORY.get(detector, "other")


def _extract_mitre(tags: List[str]) -> List[str]:
    #Extracts 'T1234' from tags of type 'mitre:T1234'
    out = []
    for t in tags:
        if t.startswith("mitre:"):
            out.append(t.split(":", 1)[1])
    return out