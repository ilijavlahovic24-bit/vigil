"""
End-to-end pipeline tests

Uses synthetic packets - no real network, no admin, works on Windows and Linux.
"""
from config import Config
from main import build_pipeline, run_pipeline, _process_event
from core.packet import Packet
from anomaly.detectors import TCP_SYN, TCP_ACK
from siem.event import Event, Severity, NetworkContext


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def make_packet(ts=1000.0, src_ip="10.0.0.5", dst_ip="8.8.8.8",
                dst_port=80, ip_proto=6, tcp_flags=TCP_SYN,
                payload=b"", app_proto=None, app_data=None, ip_len=None):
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


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

def test_config_defaults():
    cfg = Config()
    assert cfg.interface is None      # Windows-friendly default
    assert cfg.promiscuous is True
    assert cfg.response_dry_run is True


def test_config_from_dict_rejects_unknown():
    try:
        Config.from_dict({"interface": "eth0", "unknown_key": 123})
        assert False, "Should have raised ValueError"
    except ValueError as e:
        assert "unknown_key" in str(e)


def test_config_from_dict_accepts_known():
    cfg = Config.from_dict({"interface": "eth0", "response_dry_run": False})
    assert cfg.interface == "eth0"
    assert cfg.response_dry_run is False


# ---------------------------------------------------------------------------
# Pipeline build
# ---------------------------------------------------------------------------

def test_pipeline_build_minimal():
    cfg = Config(
        rules_file=None,
        correlation_enabled=False,
        alerting_enabled=False,
        response_enabled=False,
    )
    ctx = build_pipeline(cfg)
    assert ctx.sig_engine is not None
    assert ctx.anomaly_detector is not None
    assert ctx.store is not None
    assert ctx.correlator is None
    assert ctx.alerter is None
    assert ctx.responder is None
    ctx.close()


def test_pipeline_build_full():
    cfg = Config(
        rules_file=None,
        correlation_enabled=True,
        alerting_enabled=True,
        alerting_console=False,
        alerting_slack_mock=False,
        alerting_email_mock=False,
        alerting_syslog_mock=False,
        response_enabled=True,
        response_dry_run=True,
    )
    ctx = build_pipeline(cfg)
    assert ctx.correlator is not None
    assert ctx.alerter is not None
    assert ctx.responder is not None
    ctx.close()


# ---------------------------------------------------------------------------
# End-to-end: port scan -> anomaly -> store -> alert
# ---------------------------------------------------------------------------
def test_pipeline_port_scan_stores_event_no_alert():
    """
    Port scan is MEDIUM severity -> stored in event store, but does NOT
    trigger event-level alert (min_severity=HIGH default).
    This is anti-alert-fatigue by design.
    """
    cfg = Config(
        rules_file=None,
        correlation_enabled=False,
        alerting_enabled=True,
        alerting_console=True,   # channel enabled, but alert won't be sent
        response_enabled=False,
    )
    ctx = build_pipeline(cfg)

    packets = []
    ts = 1000.0
    for port in range(1, 21):
        packets.append(make_packet(ts=ts, dst_port=port))
        ts += 0.1

    run_pipeline(iter(packets), ctx)

    # Event IS stored
    events = ctx.store.query(category="recon")
    assert len(events) >= 1
    assert any(ev.source == "anomaly:port_scan" for ev in events)

    # But NO alert sent (MEDIUM < HIGH)
    assert ctx._alerts == 0

    ctx.close()


def test_pipeline_syn_flood_alerts():
    """
    SYN flood is HIGH severity -> stored in event store AND triggers
    event-level alert (no correlation needed).
    """
    cfg = Config(
        rules_file=None,
        correlation_enabled=False,
        alerting_enabled=True,
        alerting_console=True,   # channel enabled — alert will be sent
        response_enabled=False,
    )
    ctx = build_pipeline(cfg)

    # 60 SYN-only packets within 10s window -> syn_flood anomaly (HIGH)
    packets = []
    ts = 1000.0
    for i in range(60):
        packets.append(make_packet(ts=ts, dst_port=80, tcp_flags=TCP_SYN))
        ts += 0.05

    run_pipeline(iter(packets), ctx)

    # Event IS stored
    events = ctx.store.query(category="dos")
    assert len(events) >= 1
    assert any(ev.source == "anomaly:syn_flood" for ev in events)

    # AND alert WAS sent (HIGH >= HIGH)
    assert ctx._alerts >= 1

    ctx.close()


# ---------------------------------------------------------------------------
# Response: CRITICAL incident → responder blocks IP (dry-run)
# ---------------------------------------------------------------------------

def test_pipeline_response_blocks_critical_incident():
    cfg = Config(
        rules_file=None,
        home_net=["10.0.0.0/24"],
        correlation_enabled=True,
        alerting_enabled=False,
        response_enabled=True,
        response_dry_run=True,
        response_min_severity="CRITICAL",
        response_max_per_minute=100,
    )
    ctx = build_pipeline(cfg)

    # Feed synthetic events directly into _process_event
    # (recon → exploit → exfil chain)
    for cat, sev in [("recon", Severity.MEDIUM),
                     ("exploit", Severity.CRITICAL),
                     ("exfil", Severity.CRITICAL)]:
        ev = Event(
            timestamp=1000.0,
            event_type="anomaly",
            severity=sev,
            source=f"test:{cat}",
            category=cat,
            network=NetworkContext(src_ip="10.0.0.5"),
        )
        _process_event(ev, ctx)

    assert "10.0.0.5" in ctx.responder.blocked_ips()
    ctx.close()


# ---------------------------------------------------------------------------
# Stop event
# ---------------------------------------------------------------------------

def test_pipeline_stop_event():
    cfg = Config(
        rules_file=None,
        correlation_enabled=False,
        alerting_enabled=False,
        response_enabled=False,
    )
    ctx = build_pipeline(cfg)
    ctx.stop_event.set()   # already set - pipeline does not process

    packets = [make_packet(ts=1000.0 + i) for i in range(10)]
    run_pipeline(iter(packets), ctx)

    assert ctx._packets == 0
    ctx.close()


# ---------------------------------------------------------------------------
# Close: rollback firewall
# ---------------------------------------------------------------------------

def test_pipeline_close_rollback():
    cfg = Config(
        rules_file=None,
        correlation_enabled=False,
        alerting_enabled=False,
        response_enabled=True,
        response_dry_run=True,
        response_min_severity="CRITICAL",
    )
    ctx = build_pipeline(cfg)
    ctx.responder.block_ip("10.0.0.5", now=1000.0)
    assert "10.0.0.5" in ctx.responder.blocked_ips()

    ctx.close()
    assert ctx.responder.blocked_ips() == []