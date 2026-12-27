from dataclasses import dataclass, field
from typing import List, Optional, Dict, Any
from uuid import uuid4

from siem.event import Event, Severity, NetworkContext


@dataclass
class Incident:
    # Identitet
    id: str = field(default_factory=lambda: str(uuid4()))
    timestamp: float = 0.0       # when first attacak started
    created_at: float = 0.0      # when incident was emited

    # Clasification
    rule_name: str = ""
    severity: Severity = Severity.HIGH

    # Context
    src_ip: Optional[str] = None
    description: str = ""

    event_ids: List[str] = field(default_factory=list)
    events: List[Event] = field(default_factory=list)

    # MITRE kill chain
    mitre_chain: List[str] = field(default_factory=list)

    tags: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_event(self) -> Event:

        network = NetworkContext(src_ip=self.src_ip) if self.src_ip else None
        return Event(
            timestamp=self.timestamp,
            event_type="incident",
            severity=self.severity,
            source=f"correlation:{self.rule_name}",
            category="incident",
            network=network,
            description=f"INCIDENT [{self.rule_name}]: {self.description}",
            mitre_ids=list(self.mitre_chain),
            tags=list(self.tags) + ["incident"],
            raw={
                "incident_id": self.id,
                "rule_name": self.rule_name,
                "event_ids": list(self.event_ids),
                "event_count": len(self.events),
                "created_at": self.created_at,
            },
            metadata=dict(self.metadata),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "created_at": self.created_at,
            "rule_name": self.rule_name,
            "severity": self.severity.name,
            "src_ip": self.src_ip,
            "description": self.description,
            "event_ids": list(self.event_ids),
            "mitre_chain": list(self.mitre_chain),
            "tags": list(self.tags),
            "metadata": self.metadata,
            "event_count": len(self.events),
        }

    def __repr__(self) -> str:
        return (f"Incident({self.rule_name}, {self.severity.name}, "
                f"src={self.src_ip}, events={len(self.events)})")