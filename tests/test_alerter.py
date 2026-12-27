# tests/test_alerter.py
"""
Unit tests for the Alerting layer (Faza 9).

Covers:
  - Alert creation from Incident / Event
  - Multi-channel dispatch
  - Severity routing
  - Deduplication (same dedup_key within window)
  - Rate limiting (per severity)
  - JSONL persistence
  - Stats
"""
import os
import tempfile
import json

from siem.event import Event, Severity, NetworkContext
from siem.incident import Incident
from siem.alert import Alert, alert_from_incident, alert_from_event
from response.channels import (
    ConsoleChannel, JsonlChannel, SlackChannel, EmailChannel, SyslogChannel,
)
from response.alerter import Alerter, DEFAULT_ROUTING


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def make_incident(ts=1000.0, rule_name="full_kill_chain",
                  src_ip="10.0.0.5", severity=Severity.CRITICAL,
                  mitre_chain=None, event_ids=None):
    return Incident(
        timestamp=ts - 10,
        created_at=ts,
        rule_name=rule_name,
        severity=severity,
        src_ip=src_ip,
        description=f"{rule_name} detected",
        event_ids=event_ids or ["ev1", "ev2", "ev3"],
        mitre_chain=mitre_chain or ["T1046", "T1190", "T1048"],
    )


def make_event(ts=1000.0, source="sig:1000001", category="exploit",
               severity=Severity.HIGH, src_ip="10.0.0.5",
               mitre_ids=None, event_type="signature"):
    return Event(
        timestamp=ts,
        event_type=event_type,
        severity=severity,
        source=source,
        category=category,
        network=NetworkContext(src_ip=src_ip, dst_ip="8.8.8.8"),
        description=f"{category} detected",
        mitre_ids=mitre_ids or ["T1190"],
    )


# ---------------------------------------------------------------------------
# Basic alert sending
# ---------------------------------------------------------------------------

def test_alert_incident_sent_to_console():
    console = ConsoleChannel()
    alerter = Alerter([console], routing={Severity.CRITICAL: ["console"]})
    alert = alerter.alert_incident(make_incident(), now=1000.0)
    assert alert is not None
    assert alert.severity == Severity.CRITICAL
    assert "console" in alert.channels_sent
    assert alerter.stats()["alerts_sent"] == 1


def test_alert_incident_multi_channel():
    console = ConsoleChannel()
    slack = SlackChannel()
    email = EmailChannel()
    alerter = Alerter(
        [console, slack, email],
        routing={Severity.CRITICAL: ["console", "slack", "email"]},
    )
    alert = alerter.alert_incident(make_incident(), now=1000.0)
    assert set(alert.channels_sent) == {"console", "slack", "email"}
    assert len(slack.sent) == 1
    assert len(email.sent) == 1


# ---------------------------------------------------------------------------
# Routing
# ---------------------------------------------------------------------------

def test_routing_by_severity():
    console = ConsoleChannel()
    slack = SlackChannel()
    alerter = Alerter([console, slack], routing={
        Severity.CRITICAL: ["console", "slack"],
        Severity.MEDIUM: ["console"],
    })
    # CRITICAL -> both channels
    a1 = alerter.alert_incident(
        make_incident(severity=Severity.CRITICAL), now=1000.0)
    assert set(a1.channels_sent) == {"console", "slack"}

    # MEDIUM -> console only (incidents are usually HIGH+; test via event)
    alerter.reset()
    a2 = alerter.alert_event(
        make_event(severity=Severity.MEDIUM), now=2000.0,
        min_severity=Severity.MEDIUM)
    assert a2.channels_sent == ["console"]


def test_no_routing_returns_none():
    console = ConsoleChannel()
    alerter = Alerter([console], routing={})   # no routes
    assert alerter.alert_incident(make_incident(), now=1000.0) is None


# ---------------------------------------------------------------------------
# Deduplication
# ---------------------------------------------------------------------------

def test_dedup_blocks_same_key_in_window():
    console = ConsoleChannel()
    alerter = Alerter([console], dedup_window_sec=300.0)
    inc = make_incident(src_ip="10.0.0.5", rule_name="full_kill_chain")

    a1 = alerter.alert_incident(inc, now=1000.0)
    assert a1 is not None

    # Same dedup_key, 60s later (within window) -> suppressed
    a2 = alerter.alert_incident(inc, now=1060.0)
    assert a2 is None
    assert alerter.stats()["suppressed_dedup"] == 1

    # After 400s (> 300) -> passes again
    a3 = alerter.alert_incident(inc, now=1400.0)
    assert a3 is not None


def test_dedup_different_src_no_suppress():
    console = ConsoleChannel()
    alerter = Alerter([console], dedup_window_sec=300.0)
    a1 = alerter.alert_incident(
        make_incident(src_ip="10.0.0.5"), now=1000.0)
    a2 = alerter.alert_incident(
        make_incident(src_ip="10.0.0.6"), now=1000.0)   # different IP
    assert a1 is not None and a2 is not None


def test_dedup_different_severity_no_suppress():
    console = ConsoleChannel()
    alerter = Alerter([console], dedup_window_sec=300.0)
    a1 = alerter.alert_incident(
        make_incident(severity=Severity.CRITICAL), now=1000.0)
    a2 = alerter.alert_incident(
        make_incident(severity=Severity.HIGH), now=1000.0)
    assert a1 is not None and a2 is not None


# ---------------------------------------------------------------------------
# Rate limiting
# ---------------------------------------------------------------------------

def test_rate_limit_blocks_burst():
    console = ConsoleChannel()
    alerter = Alerter(
        [console],
        dedup_window_sec=0.0,   # disable dedup for this test
        rate_limit_per_severity={Severity.CRITICAL: 2},
        rate_limit_window_sec=60.0,
    )
    # First 2 pass
    assert alerter.alert_incident(
        make_incident(src_ip="10.0.0.1"), now=1000.0) is not None
    assert alerter.alert_incident(
        make_incident(src_ip="10.0.0.2"), now=1001.0) is not None
    # Third -> blocked (limit 2/60s)
    assert alerter.alert_incident(
        make_incident(src_ip="10.0.0.3"), now=1002.0) is None
    assert alerter.stats()["suppressed_rate"] == 1

    # After 60s window -> passes again
    assert alerter.alert_incident(
        make_incident(src_ip="10.0.0.4"), now=1065.0) is not None


# ---------------------------------------------------------------------------
# Event alerting
# ---------------------------------------------------------------------------

def test_event_alert_high_severity_only():
    console = ConsoleChannel()
    alerter = Alerter([console])
    # LOW event -> doesn't pass (min_severity=HIGH default)
    a_low = alerter.alert_event(
        make_event(severity=Severity.LOW), now=1000.0)
    assert a_low is None
    # HIGH event -> passes
    a_high = alerter.alert_event(
        make_event(severity=Severity.HIGH), now=1000.0)
    assert a_high is not None


def test_event_alert_ignores_incident_type():
    console = ConsoleChannel()
    alerter = Alerter([console])
    # event_type="incident" -> ignored (incidents go through alert_incident)
    ev = make_event(severity=Severity.CRITICAL, event_type="incident")
    assert alerter.alert_event(ev, now=1000.0) is None


# ---------------------------------------------------------------------------
# Alert field conversion
# ---------------------------------------------------------------------------

def test_alert_from_incident_fields():
    inc = make_incident(
        ts=1200.0,
        rule_name="full_kill_chain",
        src_ip="10.0.0.5",
        severity=Severity.CRITICAL,
        mitre_chain=["T1046", "T1190", "T1048"],
        event_ids=["e1", "e2", "e3"],
    )
    alert = alert_from_incident(inc, timestamp=1200.0)
    assert alert.severity == Severity.CRITICAL
    assert alert.source == "incident:full_kill_chain"
    assert alert.incident_id == inc.id
    assert alert.event_ids == ["e1", "e2", "e3"]
    assert alert.src_ip == "10.0.0.5"
    assert alert.mitre_chain == ["T1046", "T1190", "T1048"]
    assert alert.metadata["event_count"] == 3


def test_alert_from_event_fields():
    ev = make_event(
        ts=1500.0, source="sig:1000001", category="exploit",
        severity=Severity.HIGH, src_ip="10.0.0.7", mitre_ids=["T1190"],
    )
    alert = alert_from_event(ev, timestamp=1500.0)
    assert alert.severity == Severity.HIGH
    assert alert.source == "event:sig:1000001"
    assert alert.incident_id is None
    assert alert.event_ids == [ev.id]
    assert alert.src_ip == "10.0.0.7"
    assert alert.mitre_chain == ["T1190"]


# ---------------------------------------------------------------------------
# JSONL channel persistence
# ---------------------------------------------------------------------------

def test_jsonl_channel_persists():
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "alerts.jsonl")
        jsonl = JsonlChannel(path)
        alerter = Alerter([jsonl])
        alerter.alert_incident(make_incident(ts=1000.0), now=1000.0)
        alerter.close()

        with open(path) as f:
            lines = f.readlines()
        assert len(lines) == 1
        d = json.loads(lines[0])
        assert d["severity"] == "CRITICAL"
        assert d["src_ip"] == "10.0.0.5"
        assert d["mitre_chain"] == ["T1046", "T1190", "T1048"]


# ---------------------------------------------------------------------------
# Stats
# ---------------------------------------------------------------------------

def test_stats_counts():
    console = ConsoleChannel()
    alerter = Alerter([console], dedup_window_sec=300.0)
    alerter.alert_incident(make_incident(src_ip="10.0.0.1"), now=1000.0)
    alerter.alert_incident(make_incident(src_ip="10.0.0.1"), now=1050.0)  # dedup
    alerter.alert_incident(make_incident(src_ip="10.0.0.2"), now=1000.0)
    stats = alerter.stats()
    assert stats["alerts_sent"] == 2
    assert stats["suppressed_dedup"] == 1