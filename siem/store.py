#EventStore - store events in memory (ring buffer) and on disk (JSONL).
import os
from collections import deque
from typing import Dict, List, Optional
import json

from siem.event import Event, Severity, NetworkContext


class EventStore:
    def __init__(self,
                 ring_size: int = 10000,
                 dedup_window_sec: float = 5.0,
                 retention_sec: float = 3600.0,
                 jsonl_path: Optional[str] = None):
        self.ring_size = ring_size
        self.dedup_window = dedup_window_sec
        self.retention = retention_sec
        self.jsonl_path = jsonl_path

        # Ring buffer (deduped view - per dedup key in widnow)
        self._events: deque = deque()

        # Index: dedup_key -> Event
        self._by_dedup_key: Dict[str, Event] = {}

        # Index: id -> Event (all events in ring buffer-u)
        self._by_id: Dict[str, Event] = {}

        # JSONL fajl
        self._jsonl_fp = None
        if jsonl_path:
            parent = os.path.dirname(jsonl_path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            self._jsonl_fp = open(jsonl_path, "a", encoding="utf-8")

    # ------------------------------------------------------------------
    # Add
    # ------------------------------------------------------------------

    def add(self, event: Event) -> Event:
        now = event.timestamp
        self._sweep_dedup(now)
        self._prune_events(now)
        # Merge or new event
        dk = event.dedup_key()
        existing = self._by_dedup_key.get(dk)

        if existing is not None:
            existing.count += 1
            existing.last_seen = now
            return existing

        # Nov event
        if event.last_seen is None:
            event.last_seen = now

        self._events.append(event)
        self._by_dedup_key[dk] = event
        self._by_id[event.id] = event
        return event

    # ------------------------------------------------------------------
    # Sweep / prune
    # ------------------------------------------------------------------

    def _sweep_dedup(self, now: float) -> None:
        expired_keys: List[str] = []
        for dk, ev in self._by_dedup_key.items():
            if now - ev.effective_last_seen() > self.dedup_window:
                expired_keys.append(dk)
        for dk in expired_keys:
            ev = self._by_dedup_key.pop(dk)
            self._append_jsonl(ev)

    def _prune_events(self, now: float) -> None:
        cutoff = now - self.retention
        while self._events:
            oldest = self._events[0]
            too_old = oldest.timestamp < cutoff
            too_many = len(self._events) >= self.ring_size
            if too_old or too_many:
                self._events.popleft()
                dk = oldest.dedup_key()
                if self._by_dedup_key.get(dk) is oldest:
                    self._append_jsonl(oldest)
                    del self._by_dedup_key[dk]
                self._by_id.pop(oldest.id, None)
            else:
                break

    # ------------------------------------------------------------------
    # JSONL persistence
    # ------------------------------------------------------------------

    def _append_jsonl(self, event: Event) -> None:
        if self._jsonl_fp:
            self._jsonl_fp.write(event.to_json() + "\n")
            self._jsonl_fp.flush()

    # ------------------------------------------------------------------
    # Query
    # ------------------------------------------------------------------

    def query(self,
              since: Optional[float] = None,
              until: Optional[float] = None,
              src_ip: Optional[str] = None,
              dst_ip: Optional[str] = None,
              category: Optional[str] = None,
              min_severity: Optional[Severity] = None,
              source: Optional[str] = None,
              event_type: Optional[str] = None,
              limit: Optional[int] = None) -> List[Event]:
        results: List[Event] = []
        for ev in self._events:
            if since is not None and ev.timestamp < since:
                continue
            if until is not None and ev.timestamp > until:
                continue
            if src_ip and (ev.network is None or ev.network.src_ip != src_ip):
                continue
            if dst_ip and (ev.network is None or ev.network.dst_ip != dst_ip):
                continue
            if category and ev.category != category:
                continue
            if min_severity is not None and ev.severity < min_severity:
                continue
            if source and ev.source != source:
                continue
            if event_type and ev.event_type != event_type:
                continue
            results.append(ev)
            if limit is not None and len(results) >= limit:
                break
        return results

    def get_by_id(self, event_id: str) -> Optional[Event]:
        return self._by_id.get(event_id)

    def count(self) -> int:
        return len(self._events)

    def total_count(self) -> int:
        return sum(ev.count for ev in self._events)

    # ------------------------------------------------------------------
    # Close
    # ------------------------------------------------------------------

    def close(self) -> None:
        for dk in list(self._by_dedup_key.keys()):
            ev = self._by_dedup_key.pop(dk)
            self._append_jsonl(ev)
        if self._jsonl_fp:
            self._jsonl_fp.close()
            self._jsonl_fp = None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def load_events_from_jsonl(path: str) -> List[Event]:
    events: List[Event] = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            d = json.loads(line)
            network = None
            if d.get("network"):
                network = NetworkContext(**d["network"])
            ev = Event(
                id=d["id"],
                timestamp=d["timestamp"],
                event_type=d.get("event_type", "detection"),
                severity=Severity.from_string(d.get("severity", "MEDIUM")),
                source=d.get("source", ""),
                category=d.get("category", ""),
                network=network,
                description=d.get("description", ""),
                mitre_ids=d.get("mitre_ids", []),
                tags=d.get("tags", []),
                raw=d.get("raw", {}),
                metadata=d.get("metadata", {}),
                count=d.get("count", 1),
                last_seen=d.get("last_seen"),
            )
            events.append(ev)
    return events