
from collections import defaultdict, deque
from typing import Dict, List, Optional, DefaultDict

from siem.alert import Alert, alert_from_incident, alert_from_event
from siem.event import Severity, Event
from siem.incident import Incident
from response.channels import Channel


# Default routing: severity -> kanali
DEFAULT_ROUTING: Dict[Severity, List[str]] = {
    Severity.CRITICAL: ["console", "jsonl", "slack", "email", "syslog"],
    Severity.HIGH:     ["console", "jsonl", "slack"],
    Severity.MEDIUM:   ["console", "jsonl"],
    Severity.LOW:      ["jsonl"],
}


class Alerter:
    def __init__(self,
                 channels: List[Channel],
                 routing: Optional[Dict[Severity, List[str]]] = None,
                 dedup_window_sec: float = 300.0,
                 rate_limit_per_severity: Optional[Dict[Severity, int]] = None,
                 rate_limit_window_sec: float = 60.0):

        self.channels: Dict[str, Channel] = {c.name: c for c in channels}
        self.routing = routing if routing is not None else dict(DEFAULT_ROUTING)
        self.dedup_window = dedup_window_sec
        self.rate_limit_window = rate_limit_window_sec
        self.rate_limits = rate_limit_per_severity or {
            Severity.CRITICAL: 5,   # max 5 CRITICAL / min
            Severity.HIGH: 10,
            Severity.MEDIUM: 30,
            Severity.LOW: 100,
        }


        self._recent_keys: Dict[str, float] = {}
        # Rate limit state: severity -> deque[timestamp]
        self._rate_windows: DefaultDict[Severity, deque] = defaultdict(deque)
        # History of sent alerta
        self._sent: List[Alert] = []
        # Statistics
        self._suppressed_dedup = 0
        self._suppressed_rate = 0

    # ------------------------------------------------------------------

    def alert_incident(self, incident: Incident,
                       now: Optional[float] = None) -> Optional[Alert]:
        if now is None:
            now = incident.created_at
        alert = alert_from_incident(incident, timestamp=now)
        return self._dispatch(alert)

    def alert_event(self, event: Event,
                    now: Optional[float] = None,
                    min_severity: Severity = Severity.HIGH) -> Optional[Alert]:
        if event.event_type not in ("signature", "anomaly"):
            return None
        if event.severity < min_severity:
            return None
        if now is None:
            now = event.timestamp
        alert = alert_from_event(event, timestamp=now)
        return self._dispatch(alert)

    # ------------------------------------------------------------------

    def _dispatch(self, alert: Alert) -> Optional[Alert]:
        now = alert.timestamp

        # 1) Dedup check
        last_sent = self._recent_keys.get(alert.dedup_key)
        if last_sent is not None and now - last_sent < self.dedup_window:
            self._suppressed_dedup += 1
            return None
        self._recent_keys[alert.dedup_key] = now

        # 2) Rate limit check (per severity)
        if not self._rate_limit_ok(alert.severity, now):
            self._suppressed_rate += 1
            return None

        # 3) Routing
        channel_names = self.routing.get(alert.severity, [])
        sent_channels: List[str] = []
        for name in channel_names:
            ch = self.channels.get(name)
            if ch is None:
                continue
            try:
                ok = ch.send(alert)
                if ok:
                    sent_channels.append(name)
            except Exception as e:
                print(f"[alerter] channel {name} failed: {e}")

        if not sent_channels:
            return None

        alert.channels_sent = sent_channels
        self._sent.append(alert)
        return alert

    # ------------------------------------------------------------------

    def _rate_limit_ok(self, severity: Severity, now: float) -> bool:
        limit = self.rate_limits.get(severity)
        if limit is None:
            return True

        w = self._rate_windows[severity]
        cutoff = now - self.rate_limit_window
        while w and w[0] < cutoff:
            w.popleft()

        if len(w) >= limit:
            return False
        w.append(now)
        return True

    # ------------------------------------------------------------------

    def all_sent(self) -> List[Alert]:
        return list(self._sent)

    def stats(self) -> Dict[str, int]:
        return {
            "alerts_sent": len(self._sent),
            "suppressed_dedup": self._suppressed_dedup,
            "suppressed_rate": self._suppressed_rate,
            "recent_keys": len(self._recent_keys),
        }

    def reset(self) -> None:
        self._recent_keys.clear()
        self._rate_windows.clear()
        self._sent.clear()
        self._suppressed_dedup = 0
        self._suppressed_rate = 0

    def close(self) -> None:
        for ch in self.channels.values():
            close = getattr(ch, "close", None)
            if close:
                close()