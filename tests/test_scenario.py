# tests/test_scenario.py
"""
End-to-end scenario tests

Each scenario:
  1. Build pipeline with a specific config
  2. Feed synthetic packets (simulating an attack)
  3. Assert the final state (events, incidents, alerts, blocks)

Synthetic - no root/admin, no live network. Works on Windows and Linux.
"""
import pytest

from main import build_pipeline, run_pipeline
from signatures.engine import SignatureEngine
from signatures.rules import parse_rule
from core.packet import Packet
from anomaly.detectors import TCP_SYN, TCP_ACK
from siem.event import Severity


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def make_packet(ts, src_ip="10.0.0.5", dst_ip="8.8.8.8",
                dst_port=80, ip_proto=6, tcp_flags=TCP_SYN,
                payload=b"", app_proto=None, app_data=None,
                ip_len=None):
    p = Packet(timestamp=ts)
    p.src_ip = src_ip
    p.dst_ip = dst_ip
    p.src_port = 40000
    p.dst_port = dst_port
    p.ip_proto = ip_proto
    p.tcp_flags = tcp_flags
    p.payload = payload
    p.app_proto = app_proto
    p.app_data = app_data or {}
    p.ip_len = ip_len or (len(payload) + 40)
    return p


def make_http_sqli_packet(ts, src_ip="10.0.0.5"):
    """HTTP request with SQLi payload in URI."""
    uri = "/search?q=1' OR 1=1"
    payload = f"GET {uri} HTTP/1.1\r\nHost: example.com\r\n\r\n".encode()
    return make_packet(
        ts=ts, src_ip=src_ip, dst_ip="93.184.216.34", dst_port=80,
        tcp_flags=TCP_ACK | 0x08,
        payload=payload,
        app_proto="HTTP",
        app_data={
            "method": "GET",
            "uri": uri,
            "host": "example.com",
            "headers": {"host": "example.com"},
            "user_agent": "",
        },
    )


def _build_sqli_engine():
    """SignatureEngine with a single SQLi rule."""
    rule = parse_rule(
        'alert tcp any any -> any 80 ('
        'msg:"SQL injection"; http_uri; content:"\' OR 1=1"; nocase; '
        'sid:1; priority:1; classtype:web-application-attack;)'
    )
    return SignatureEngine([rule], use_fast_pattern=True)


# ===========================================================================
# Scenario 1: Full kill chain - recon → exploit → exfil
# ===========================================================================

def test_scenario_full_kill_chain(scenario_config):
    """
    Attack: port scan → SQLi → DNS tunneling (same src IP, within windows).

    Expected:
      - 3 events in store (recon, exploit, exfil)
      - full_kill_chain incident (CRITICAL)
      - alert sent
      - IP blocked (dry-run)
    """
    ctx = build_pipeline(scenario_config)
    ctx.sig_engine = _build_sqli_engine()

    packets = []
    ts = 1000.0

    # --- Phase 1: Port scan (recon) - 20 unique ports ---
    for port in range(1, 21):
        packets.append(make_packet(ts=ts, dst_port=port))
        ts += 0.1

    # --- Phase 2: SQLi (exploit) - 10s after recon (within 120s window) ---
    ts += 10.0
    packets.append(make_http_sqli_packet(ts, src_ip="10.0.0.5"))
    ts += 5.0

    # --- Phase 3: DNS tunneling (exfil) - 5s after exploit (within 300s window) ---
    for i in range(3):
        packets.append(make_packet(
            ts=ts, dst_ip="8.8.8.8", dst_port=53, ip_proto=17,
            app_proto="DNS",
            app_data={
                "qname": "A" * 80 + f".{i}.evil.com",
                "qtype_name": "TXT",
                "is_response": False,
            },
        ))
        ts += 1.0

    run_pipeline(iter(packets), ctx)

    # --- Assertions: all layers ---

    # 1. Store: 3 categories
    events = ctx.store.query()
    categories = {ev.category for ev in events}
    assert "recon" in categories, f"Recon event missing: {categories}"
    assert "exploit" in categories, f"Exploit event missing: {categories}"
    assert "exfil" in categories, f"Exfil event missing: {categories}"

    # 2. Correlator: full_kill_chain incident
    incidents = ctx.correlator.all_incidents()
    names = [inc.rule_name for inc in incidents]
    assert "full_kill_chain" in names, f"Incident missing: {names}"

    fkc = next(inc for inc in incidents if inc.rule_name == "full_kill_chain")
    assert fkc.severity == Severity.CRITICAL
    assert fkc.src_ip == "10.0.0.5"
    assert len(fkc.events) == 3
    assert fkc.mitre_chain == ["T1046", "T1190", "T1048"]

    # 3. Alerter: alerts sent
    assert ctx._alerts >= 1

    # 4. Responder: IP blocked (dry-run)
    assert "10.0.0.5" in ctx.responder.blocked_ips()

    ctx.close()


# ===========================================================================
# Scenario 2: SYN flood
# ===========================================================================

def test_scenario_syn_flood(scenario_config):
    """SYN flood from one IP -> syn_flood anomaly, HIGH severity."""
    ctx = build_pipeline(scenario_config)

    packets = []
    ts = 1000.0
    for i in range(100):
        packets.append(make_packet(
            ts=ts, src_ip="10.0.0.99", dst_port=80, tcp_flags=TCP_SYN,
        ))
        ts += 0.05

    run_pipeline(iter(packets), ctx)

    events = ctx.store.query(source="anomaly:syn_flood")
    assert len(events) >= 1
    assert events[0].severity == Severity.HIGH
    assert events[0].category == "dos"
    assert "T1498" in events[0].mitre_ids

    ctx.close()


# ===========================================================================
# Scenario 3: Beaconing (C2)
# ===========================================================================

def test_scenario_beaconing(scenario_config):
    """Regular SYN every 60s -> beaconing anomaly."""
    ctx = build_pipeline(scenario_config)

    packets = []
    ts = 1000.0
    for i in range(10):
        packets.append(make_packet(
            ts=ts, src_ip="10.0.0.5", dst_ip="6.6.6.6", dst_port=443,
        ))
        ts += 60.0

    run_pipeline(iter(packets), ctx)

    events = ctx.store.query(source="anomaly:beaconing")
    assert len(events) >= 1
    assert events[0].category == "c2"
    assert "T1071" in events[0].mitre_ids

    ctx.close()


# ===========================================================================
# Scenario 4: Normal traffic - no false positives
# ===========================================================================

def test_scenario_normal_traffic(scenario_config):
    """Legitimate HTTPS traffic - no incidents, no blocks."""
    ctx = build_pipeline(scenario_config)

    packets = []
    ts = 1000.0
    for i in range(10):
        packets.append(make_packet(
            ts=ts, dst_ip="93.184.216.34", dst_port=443, tcp_flags=TCP_SYN,
        ))
        ts += 0.05
        packets.append(make_packet(
            ts=ts, dst_ip="93.184.216.34", dst_port=443,
            tcp_flags=TCP_SYN | TCP_ACK,
        ))
        ts += 0.5

    run_pipeline(iter(packets), ctx)

    incidents = ctx.correlator.all_incidents()
    assert len(incidents) == 0, f"Unexpected incidents: {incidents}"
    assert ctx.responder.blocked_ips() == []

    ctx.close()


# ===========================================================================
# Scenario 5: Allowlist - gateway is never blocked
# ===========================================================================

def test_scenario_allowlist_protects_gateway(scenario_config):
    """Allowlisted IP cannot be blocked directly."""
    scenario_config.response_allowlist = ["192.168.1.1"]
    ctx = build_pipeline(scenario_config)

    # Attempt to block the allowlisted gateway -> rejected
    result = ctx.responder.block_ip("192.168.1.1", now=1000.0, reason="test")
    assert result is False
    assert "192.168.1.1" not in ctx.responder.blocked_ips()

    # Non-allowlisted IP -> blocked
    result2 = ctx.responder.block_ip("10.0.0.5", now=1001.0, reason="test")
    assert result2 is True
    assert "10.0.0.5" in ctx.responder.blocked_ips()

    ctx.close()


# ===========================================================================
# Scenario 6: Rate limit - max N blocks per minute
# ===========================================================================

def test_scenario_rate_limit(scenario_config):
    """5 distinct IPs attempt to be blocked in the same minute; rate limit allows only 3."""
    scenario_config.response_max_per_minute = 3
    ctx = build_pipeline(scenario_config)

    for i in range(5):
        src = f"10.0.0.{10 + i}"
        ctx.responder.block_ip(src, now=1000.0, reason="test")

    assert len(ctx.responder.blocked_ips()) == 3

    ctx.close()


# ===========================================================================
# Scenario 7: Correlation window - exceeded
# ===========================================================================

def test_scenario_window_exceeded_no_incident(scenario_config):
    """
    Recon at t=1000, exploit at t=1200 - 200s gap exceeds 120s window
    -> no recon_then_exploit incident.
    """
    ctx = build_pipeline(scenario_config)
    ctx.sig_engine = _build_sqli_engine()

    packets = []
    ts = 1000.0

    # Port scan at t=1000
    for port in range(1, 20):
        packets.append(make_packet(ts=ts, dst_port=port))
        ts += 0.1

    # SQLi at t=1200 (200s later - beyond 120s window)
    packets.append(make_http_sqli_packet(1200.0))

    run_pipeline(iter(packets), ctx)

    incidents = ctx.correlator.all_incidents()
    names = [inc.rule_name for inc in incidents]
    assert "recon_then_exploit" not in names, (
        f"Should not trigger - window exceeded: {names}"
    )

    ctx.close()