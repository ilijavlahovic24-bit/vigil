from dataclasses import dataclass, field
from collections import defaultdict
from typing import Optional, List, Dict, Set, Tuple

from siem.event import Event, Severity
from siem.incident import Incident


# ---------------------------------------------------------------------------
# Stage -one step in kill chain-u
# ---------------------------------------------------------------------------

@dataclass
class Stage:
    category: Optional[str] = None
    source: Optional[str] = None
    mitre_ids: Set[str] = field(default_factory=set)   # event mora imati BAR JEDAN
    min_severity: Optional[Severity] = None
    window_sec: float = 60.0
    description: str = ""

    def matches(self, event: Event) -> bool:
        if self.category and event.category != self.category:
            return False
        if self.source and event.source != self.source:
            return False
        if self.mitre_ids and not (self.mitre_ids & set(event.mitre_ids)):
            return False
        if self.min_severity is not None and event.severity < self.min_severity:
            return False
        return True


# ---------------------------------------------------------------------------
# CorrelationRule
# ---------------------------------------------------------------------------

@dataclass
class CorrelationRule:
    name: str
    stages: List[Stage]
    incident_severity: Severity = Severity.HIGH
    description: str = ""
    mitre_chain: List[str] = field(default_factory=list)
    suppression_sec: float = 300.0


# ---------------------------------------------------------------------------
# Internal state
# ---------------------------------------------------------------------------

@dataclass
class _State:
    rule_name: str
    stage_index: int
    first_event_ts: float
    events: List[Event]
    last_event_ts: float


# ---------------------------------------------------------------------------
# Correlator
# ---------------------------------------------------------------------------

class Correlator:
    def __init__(self, rules: Optional[List[CorrelationRule]] = None):
        self.rules = list(rules) if rules else []
        self._rules_by_name: Dict[str, CorrelationRule] = {
            r.name: r for r in self.rules
        }
        self._state: Dict[str, Dict[str, _State]] = defaultdict(dict)
        self._suppress: Dict[Tuple[str, str], float] = {}
        self._incidents: List[Incident] = []

    # ------------------------------------------------------------------

    def add_rule(self, rule: CorrelationRule) -> None:
        self.rules.append(rule)
        self._rules_by_name[rule.name] = rule

    # ------------------------------------------------------------------

    def process(self, event: Event) -> List[Incident]:
        if event.event_type not in ("signature", "anomaly"):
            return []
        if not event.network or not event.network.src_ip:
            return []

        src_ip = event.network.src_ip
        now = event.timestamp

        # Prune stale state za ovaj IP
        self._prune_stale(src_ip, now)

        new_incidents: List[Incident] = []
        for rule in self.rules:
            inc = self._try_rule(event, rule, src_ip)
            if inc:
                new_incidents.append(inc)
        return new_incidents

    def correlate_events(self, events: List[Event]) -> List[Incident]:

        all_incidents: List[Incident] = []
        for ev in sorted(events, key=lambda e: e.timestamp):
            all_incidents.extend(self.process(ev))
        return all_incidents

    def reset(self) -> None:

        self._state.clear()
        self._suppress.clear()
        self._incidents.clear()

    # ------------------------------------------------------------------

    def _prune_stale(self, src_ip: str, now: float) -> None:

        states = self._state.get(src_ip)
        if not states:
            return

        stale: List[str] = []
        for rule_name, state in states.items():
            rule = self._rules_by_name[rule_name]
            next_idx = state.stage_index + 1
            if next_idx >= len(rule.stages):
                stale.append(rule_name)
                continue
            next_stage = rule.stages[next_idx]
            if now - state.last_event_ts > next_stage.window_sec:
                stale.append(rule_name)
        for rule_name in stale:
            del states[rule_name]

    def prune_all(self, now: float) -> int:

        total = 0
        for src_ip in list(self._state.keys()):
            before = len(self._state[src_ip])
            self._prune_stale(src_ip, now)
            total += before - len(self._state[src_ip])
        return total

    # ------------------------------------------------------------------

    def _try_rule(self, event: Event, rule: CorrelationRule,
                  src_ip: str) -> Optional[Incident]:
        now = event.timestamp
        state = self._state[src_ip].get(rule.name)

        if state is None:
            if not rule.stages[0].matches(event):
                return None

            if len(rule.stages) == 1:
                return self._emit_incident(rule, src_ip, [event], now, now)

            self._state[src_ip][rule.name] = _State(
                rule_name=rule.name,
                stage_index=0,
                first_event_ts=now,
                events=[event],
                last_event_ts=now,
            )
            return None

        next_idx = state.stage_index + 1
        if next_idx >= len(rule.stages):
            del self._state[src_ip][rule.name]
            return None

        next_stage = rule.stages[next_idx]

        # Window check
        if now - state.last_event_ts > next_stage.window_sec:
            del self._state[src_ip][rule.name]
            return None

        if not next_stage.matches(event):
            return None

        # Match! Advance state
        state.stage_index = next_idx
        state.events.append(event)
        state.last_event_ts = now

        # Complete?
        if state.stage_index == len(rule.stages) - 1:
            events = list(state.events)
            first_ts = state.first_event_ts
            del self._state[src_ip][rule.name]
            return self._emit_incident(rule, src_ip, events, first_ts, now)

        return None

    # ------------------------------------------------------------------

    def _emit_incident(self, rule: CorrelationRule, src_ip: str,
                       events: List[Event], first_ts: float,
                       now: float) -> Optional[Incident]:
        # Suppression check
        key = (src_ip, rule.name)
        last_emit = self._suppress.get(key)
        if last_emit is not None and now - last_emit < rule.suppression_sec:
            return None
        self._suppress[key] = now

        # MITRE chain
        if rule.mitre_chain:
            mitre_chain = list(rule.mitre_chain)
        else:
            seen: Set[str] = set()
            mitre_chain = []
            for ev in events:
                for m in ev.mitre_ids:
                    if m not in seen:
                        seen.add(m)
                        mitre_chain.append(m)

        incident = Incident(
            timestamp=first_ts,
            created_at=now,
            rule_name=rule.name,
            severity=rule.incident_severity,
            src_ip=src_ip,
            description=rule.description,
            event_ids=[ev.id for ev in events],
            events=events,
            mitre_chain=mitre_chain,
        )
        self._incidents.append(incident)
        return incident

    # ------------------------------------------------------------------

    def all_incidents(self) -> List[Incident]:
        return list(self._incidents)

    def stats(self) -> Dict[str, int]:
        active_states = sum(len(v) for v in self._state.values())
        return {
            "rules": len(self.rules),
            "active_states": active_states,
            "incidents_emitted": len(self._incidents),
            "suppress_entries": len(self._suppress),
        }