"""
Alert -notification to the analyst.

Alert is the output of Alerting. Not the same as Event (it's a record in SIEM)
or Incident (group of events). Alert is "something you need to see".

Contains:
- id - unique identifier
- timestamp - when the alert was sent
- severity - CRITICAL/HIGH/MEDIUM/LOW
- title - short title (for Slack/email subject)
- description - longer description
- source - "incident:full_kill_chain" | "event:sig:1000001"
- incident_id - if it comes from an incident
- event_ids - which events caused it
- src_ip, dst_ip - network context
- mitre_chain - kill chain techniques
- dedup_key - for deduplication
- channels_sent - to which channels it was sent (populated by Alerter)
- metadata - additional data
"""

from dataclasses import dataclass, field
from typing import Optional, List, Dict, Any
from uuid import uuid4

from siem.event import Severity
from siem.incident import Incident


@dataclass
class Alert:
    id: str = field(default_factory=lambda: str(uuid4()))
    timestamp: float = 0.0

    severity: Severity = Severity.MEDIUM

    title: str = ""
    description: str = ""
    source: str = ""                       # "incident:..." | "event:..."

    incident_id: Optional[str] = None
    event_ids: List[str] = field(default_factory=list)
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    mitre_chain: List[str] = field(default_factory=list)

    # Dedup
    dedup_key: str = ""


    channels_sent: List[str] = field(default_factory=list)


    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "severity": self.severity.name,
            "title": self.title,
            "description": self.description,
            "source": self.source,
            "incident_id": self.incident_id,
            "event_ids": list(self.event_ids),
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "mitre_chain": list(self.mitre_chain),
            "dedup_key": self.dedup_key,
            "channels_sent": list(self.channels_sent),
            "metadata": self.metadata,
        }

    def __repr__(self) -> str:
        return (f"Alert({self.severity.name}, {self.title!r}, "
                f"src={self.src_ip}, channels={self.channels_sent})")


# ---------------------------------------------------------------------------
# Adapteri: Incident / Event -> Alert
# ---------------------------------------------------------------------------

def alert_from_incident(incident: Incident, timestamp: float) -> Alert:
    """Converts an Incident into an Alert."""
    title = f"{incident.rule_name}: {incident.description}"
    if len(title) > 100:
        title = title[:97] + "..."

    dedup_key = "|".join([
        incident.severity.name,
        f"incident:{incident.rule_name}",
        incident.src_ip or "",
    ])

    return Alert(
        timestamp=timestamp,
        severity=incident.severity,
        title=title,
        description=incident.description,
        source=f"incident:{incident.rule_name}",
        incident_id=incident.id,
        event_ids=list(incident.event_ids),
        src_ip=incident.src_ip,
        dst_ip=None,
        mitre_chain=list(incident.mitre_chain),
        dedup_key=dedup_key,
        metadata={
            "event_count": len(incident.event_ids),
            "incident_first_ts": incident.timestamp,
            "incident_created_at": incident.created_at,
        },
    )


def alert_from_event(event, timestamp: float) -> Alert:
    """Pretvara visoko-severity Event (bez incidenta) u Alert."""
    src_ip = event.network.src_ip if event.network else None
    dst_ip = event.network.dst_ip if event.network else None

    dedup_key = "|".join([
        event.severity.name,
        f"event:{event.source}",
        src_ip or "",
    ])

    return Alert(
        timestamp=timestamp,
        severity=event.severity,
        title=f"{event.source}: {event.description[:80]}",
        description=event.description,
        source=f"event:{event.source}",
        incident_id=None,
        event_ids=[event.id],
        src_ip=src_ip,
        dst_ip=dst_ip,
        mitre_chain=list(event.mitre_ids),
        dedup_key=dedup_key,
        metadata={
            "event_type": event.event_type,
            "category": event.category,
        },
    )