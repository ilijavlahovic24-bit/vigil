from typing import Dict, List, Optional, Tuple
from siem.store import EventStore
from siem.event import Event, Severity


class EventAggregator:
    def __init__(self, store: EventStore):
        self.store = store

    # ------------------------------------------------------------------
    # Counts
    # ------------------------------------------------------------------

    def count_by_src_ip(self, window_sec: float, now: float) -> Dict[str, int]:
        #{src_ip: total_count}
        since = now - window_sec
        counts: Dict[str, int] = {}
        for ev in self.store.query(since=since):
            if ev.network and ev.network.src_ip:
                ip = ev.network.src_ip
                counts[ip] = counts.get(ip, 0) + ev.count
        return counts

    def count_by_category(self, window_sec: float, now: float) -> Dict[str, int]:
        #{category: total_count}
        since = now - window_sec
        counts: Dict[str, int] = {}
        for ev in self.store.query(since=since):
            counts[ev.category] = counts.get(ev.category, 0) + ev.count
        return counts

    def count_by_dst_ip(self, window_sec: float, now: float) -> Dict[str, int]:
        since = now - window_sec
        counts: Dict[str, int] = {}
        for ev in self.store.query(since=since):
            if ev.network and ev.network.dst_ip:
                ip = ev.network.dst_ip
                counts[ip] = counts.get(ip, 0) + ev.count
        return counts

    # ------------------------------------------------------------------
    # Top-N
    # ------------------------------------------------------------------

    def top_src_ips(self, window_sec: float, now: float,
                    n: int = 10) -> List[Tuple[str, int]]:
        counts = self.count_by_src_ip(window_sec, now)
        return sorted(counts.items(), key=lambda x: -x[1])[:n]

    def top_categories(self, window_sec: float, now: float,
                       n: int = 5) -> List[Tuple[str, int]]:
        counts = self.count_by_category(window_sec, now)
        return sorted(counts.items(), key=lambda x: -x[1])[:n]

    # ------------------------------------------------------------------
    # Filter helpers
    # ------------------------------------------------------------------

    def events_for_src(self, src_ip: str, window_sec: float,
                       now: float) -> List[Event]:
        return self.store.query(since=now - window_sec, src_ip=src_ip)

    def events_for_category(self, category: str, window_sec: float,
                            now: float) -> List[Event]:
        return self.store.query(since=now - window_sec, category=category)

    def has_recent_category(self, src_ip: str, category: str,
                            window_sec: float, now: float) -> bool:
        evs = self.store.query(
            since=now - window_sec, src_ip=src_ip, category=category,
        )
        return len(evs) > 0

    def recent_events_with_severity(self, min_severity: Severity,
                                    window_sec: float,
                                    now: float) -> List[Event]:
        return self.store.query(
            since=now - window_sec, min_severity=min_severity,
        )

    # ------------------------------------------------------------------
    # Rate
    # ------------------------------------------------------------------

    def events_per_second(self, window_sec: float, now: float) -> float:
        since = now - window_sec
        total = sum(ev.count for ev in self.store.query(since=since))
        return total / window_sec if window_sec > 0 else 0.0