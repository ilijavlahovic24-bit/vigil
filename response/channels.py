import os
from abc import ABC, abstractmethod
import json
from typing import Optional

from siem.alert import Alert
from siem.event import Severity


# ---------------------------------------------------------------------------
# Base
# ---------------------------------------------------------------------------

class Channel(ABC):
    name: str = "base"

    @abstractmethod
    def send(self, alert: Alert) -> bool:
        ...


# ---------------------------------------------------------------------------
# Console channel
# ---------------------------------------------------------------------------

_SEVERITY_STYLE = {
    Severity.CRITICAL: ("‼", "CRITICAL"),
    Severity.HIGH:     ("⚠ ", "HIGH"),
    Severity.MEDIUM:   ("ℹ ", "MEDIUM"),
    Severity.LOW:      ("·  ", "LOW"),
}


class ConsoleChannel(Channel):
    name = "console"

    def send(self, alert: Alert) -> bool:
        emoji, sev = _SEVERITY_STYLE.get(alert.severity, ("?", "?"))
        line = "═" * 64
        print(f"\n╔{line}╗")
        print(f"║ {emoji} {sev:<10} ALERT".ljust(65) + " ║")
        print(f"╠{line}╣")
        print(f"║ {alert.title[:60]:<62} ║")
        if alert.src_ip:
            print(f"║ Source IP:  {alert.src_ip:<48} ║")
        if alert.dst_ip:
            print(f"║ Dest IP:    {alert.dst_ip:<48} ║")
        if alert.mitre_chain:
            chain = " → ".join(alert.mitre_chain)
            print(f"║ MITRE:      {chain[:48]:<48} ║")
        ev_count = alert.metadata.get("event_count", len(alert.event_ids))
        print(f"║ Events:     {ev_count:<48} ║")
        if alert.incident_id:
            print(f"║ Incident:   {alert.incident_id[:48]:<48} ║")
        print(f"╚{line}╝")
        return True


# ---------------------------------------------------------------------------
# JSONL channel
# ---------------------------------------------------------------------------

class JsonlChannel(Channel):
    name = "jsonl"

    def __init__(self, path: str):
        self.path = path
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._fp = open(path, "a", encoding="utf-8")

    def send(self, alert: Alert) -> bool:
        self._fp.write(json.dumps(alert.to_dict(), default=str) + "\n")
        self._fp.flush()
        return True

    def close(self):
        if self._fp:
            self._fp.close()
            self._fp = None


# ---------------------------------------------------------------------------
# Mock channels
# ---------------------------------------------------------------------------

class SlackChannel(Channel):
    name = "slack"

    def __init__(self, webhook_url: Optional[str] = None, mock: bool = True):
        self.webhook_url = webhook_url
        self.mock = mock
        self.sent: list = []

    def send(self, alert: Alert) -> bool:
        payload = {
            "text": f"{alert.severity.name}: {alert.title}",
            "blocks": [
                {"type": "section",
                 "text": {"type": "mrkdwn",
                          "text": f"*{alert.severity.name}* — {alert.title}\n"
                                  f"src: `{alert.src_ip}`\n"
                                  f"MITRE: {', '.join(alert.mitre_chain) or 'n/a'}"}},
            ],
        }
        if self.mock:
            self.sent.append(payload)
            return True
        # In production:
        # import requests
        # r = requests.post(self.webhook_url, json=payload, timeout=5)
        # return r.status_code == 200
        return False


class EmailChannel(Channel):
    name = "email"

    def __init__(self, to: str = "soc@example.com", mock: bool = True):
        self.to = to
        self.mock = mock
        self.sent: list = []

    def send(self, alert: Alert) -> bool:
        msg = {
            "to": self.to,
            "subject": f"[{alert.severity.name}] {alert.title}",
            "body": alert.description,
        }
        if self.mock:
            self.sent.append(msg)
            return True
        return False


class SyslogChannel(Channel):
    name = "syslog"

    def __init__(self, mock: bool = True):
        self.mock = mock
        self.sent: list = []

    def send(self, alert: Alert) -> bool:
        msg = f"ALERT severity={alert.severity.name} src={alert.src_ip} msg={alert.title}"
        if self.mock:
            self.sent.append(msg)
            return True
        return False