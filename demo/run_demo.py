# demo/run_demo.py
"""
Synthetic end-to-end demo - works everywhere (no admin, no network).

Shows the full pipeline through 3 attack phases:
  1. Port scan (recon)
  2. SQL injection (exploit)
  3. DNS tunneling (exfil)

Result: full_kill_chain incident -> alert -> IP blocked (dry-run).

Usage:
    python demo/run_demo.py
"""
import os
import sys
import tempfile
import logging

# Add project root to sys.path - works from any directory
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from config import Config
from main import build_pipeline, run_pipeline
from signatures.engine import SignatureEngine
from signatures.rules import parse_rule
from core.packet import Packet
from anomaly.detectors import TCP_SYN, TCP_ACK

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("demo")


def banner(title):
    print(f"\n{'=' * 72}")
    print(f"  {title}")
    print('=' * 72)


def make_packet(ts, src_ip="10.0.0.5", dst_ip="93.184.216.34",
                dst_port=80, ip_proto=6, tcp_flags=TCP_SYN,
                payload=b"", app_proto=None, app_data=None):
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
    p.ip_len = len(payload) + 40
    return p


def make_http_sqli(ts, src_ip="10.0.0.5"):
    uri = "/search?q=1' OR 1=1"
    payload = f"GET {uri} HTTP/1.1\r\nHost: example.com\r\n\r\n".encode()
    return make_packet(
        ts=ts, src_ip=src_ip, dst_port=80,
        tcp_flags=TCP_ACK | 0x08, payload=payload,
        app_proto="HTTP",
        app_data={
            "method": "GET", "uri": uri, "host": "example.com",
            "headers": {"host": "example.com"}, "user_agent": "",
        },
    )


def run_phase(ctx, packets, label):
    """Feed packets through pipeline, print before/after stats."""
    print(f"\n>>> {label}")
    before_events = ctx.store.count()
    before_incidents = ctx._incidents
    before_alerts = ctx._alerts
    before_blocks = ctx._blocks

    run_pipeline(iter(packets), ctx)

    print(f"    Events in store:  {ctx.store.count() - before_events} new "
          f"({ctx.store.count()} total)")
    print(f"    Incidents:        {ctx._incidents - before_incidents} new "
          f"({ctx._incidents} total)")
    print(f"    Alerts:           {ctx._alerts - before_alerts} new "
          f"({ctx._alerts} total)")
    print(f"    Blocks:           {ctx._blocks - before_blocks} new "
          f"({ctx._blocks} total)")


def main():
    with tempfile.TemporaryDirectory() as tmp:
        config = Config(
            interface=None,                # synthetic - interface not used
            home_net=["10.0.0.0/24"],
            rules_file=None,               # rules added programmatically below
            correlation_enabled=True,
            alerting_enabled=True,
            alerting_console=True,         # show the alert format
            alerting_slack_mock=False,
            alerting_email_mock=False,
            alerting_syslog_mock=False,
            events_jsonl_path=os.path.join(tmp, "events.jsonl"),
            alerts_jsonl_path=os.path.join(tmp, "alerts.jsonl"),
            response_enabled=True,
            response_dry_run=True,         # dry-run - no real firewall
            response_min_severity="CRITICAL",
            response_max_per_minute=100,
        )

        ctx = build_pipeline(config)

        # Add SQLi rule programmatically
        rule = parse_rule(
            'alert tcp any any -> any 80 ('
            'msg:"SQL injection - OR 1=1"; http_uri; '
            'content:"\' OR 1=1"; nocase; '
            'sid:1000001; priority:1; classtype:web-application-attack;)'
        )
        ctx.sig_engine = SignatureEngine([rule], use_fast_pattern=True)

        banner("NIDS/SOC-in-a-box - Synthetic Demo")
        print(f"Config: home_net={config.home_net}, response=dry-run")
        print(f"Rules loaded: {len(ctx.sig_engine.rules)}")
        print(f"\nSimulated attack: 10.0.0.5 -> 93.184.216.34")
        print(f"  Phase 1: Port scan (20 ports)   -> recon")
        print(f"  Phase 2: SQL injection          -> exploit")
        print(f"  Phase 3: DNS tunneling          -> exfil")
        print(f"  Expected: full_kill_chain incident -> CRITICAL alert -> block")

        ts = 1000.0

        # --- Phase 1: Port scan ---
        phase1 = []
        for port in range(1, 21):
            phase1.append(make_packet(ts=ts, dst_port=port))
            ts += 0.1
        run_phase(ctx, phase1, "PHASE 1: Port scan (recon)")

        # --- Phase 2: SQL injection ---
        ts += 10.0
        phase2 = [make_http_sqli(ts)]
        ts += 5.0
        run_phase(ctx, phase2, "PHASE 2: SQL injection (exploit)")

        # --- Phase 3: DNS tunneling ---
        phase3 = []
        for i in range(3):
            phase3.append(make_packet(
                ts=ts, dst_ip="8.8.8.8", dst_port=53, ip_proto=17,
                app_proto="DNS",
                app_data={
                    "qname": "A" * 80 + f".{i}.evil.com",
                    "qtype_name": "TXT",
                    "is_response": False,
                },
            ))
            ts += 1.0
        run_phase(ctx, phase3, "PHASE 3: DNS tunneling (exfil)")

        # --- Final summary ---
        banner("FINAL SUMMARY")

        print("\nIncidents emitted:")
        for inc in ctx.correlator.all_incidents():
            print(f"  [{inc.severity.name:8}] {inc.rule_name}")
            print(f"      src={inc.src_ip}, events={len(inc.events)}, "
                  f"MITRE={inc.mitre_chain}")
            print(f"      started={inc.timestamp:.1f}, "
                  f"detected={inc.created_at:.1f}")

        print("\nEvents in store:")
        for ev in ctx.store.query():
            print(f"  [{ev.severity.name:8}] {ev.source} "
                  f"(cat={ev.category}, count={ev.count})")

        print("\nAlerts sent:")
        for a in ctx.alerter.all_sent():
            print(f"  [{a.severity.name:8}] {a.title}")
            print(f"      channels={a.channels_sent}")

        print("\nBlocked IPs (dry-run):")
        for ip in ctx.responder.blocked_ips():
            print(f"  [BLOCK] {ip}")

        print("\nStats:")
        for k, v in ctx.alerter.stats().items():
            print(f"  alerter.{k} = {v}")
        for k, v in ctx.responder.stats().items():
            print(f"  responder.{k} = {v}")

        ctx.close()
        print("\nDemo complete - shutdown clean (rollback done)")


if __name__ == "__main__":
    main()