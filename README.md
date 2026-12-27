# Vigil

> Network Intrusion Detection & Response System (NIDS/SOC-in-a-box) written in Python.



Vigil is a full-stack network security monitoring platform built from scratch in Python. It captures and decodes network traffic, detects intrusions via signature-based and anomaly-based engines, correlates security events across flows, and triggers automated responses - all within a single, self-contained system.

---

## Features

1. **Packet Capture (`capture/sniffer.py`)** -streaming generator, promiscuous mode, graceful `stop_event`, scapy + Npcap on Windows / `AF_PACKET` on Linux.
2. **DPI L2–L4 (`dpi/parser.py`)** - manual parsing of Ethernet, IPv4 (variable `IHL`), TCP (variable `Data Offset` + flags bitmask), UDP.
3. **DPI L7 (`dpi/app_parsers.py`)** - HTTP (method, URI, headers, Host, User-Agent), DNS (QNAME labels, QTYPE, TXT), TLS ClientHello SNI (`0x0000` extension), protocol fingerprinting.
4. **Signature Engine (`signatures/`)** - Snort/Suricata-style DSL, sticky buffers (`http_uri`, `http_user_agent`, `dns_query`, `tls_sni`), `content`/`nocase`/`depth`/`offset`/`pcre`, inline hex `|de ad be ef|`, Aho-Corasick fast-pattern prefilter (`O(n+m+z)`).
5. **Anomaly Detection (`anomaly/`)** - EWMA baseline + z-score, sliding windows; detectors: `port_scan`, `syn_flood`, `dns_tunneling`, `data_exfiltration`, `beaconing`, plus statistical.
6. **SIEM Event Model (`siem/event.py`, `enrichment.py`)** - unified `Event`, `IntEnum` severity (LOW..CRITICAL), nested `NetworkContext`, MITRE ATT&CK IDs, `dedup_key()`, JSON serialization, mock GeoIP / threat-intel enrichment.
7. **Event Store (`siem/store.py`, `aggregator.py`)** - ring buffer + JSONL persistence, deduplication window (default 5s), time + size retention, query API, `EventAggregator` (top-N, counts, `has_recent_category`).
8. **Correlation Engine (`siem/correlator.py`, `incident.py`, `correlation_rules.py`)** - per-IP state machine, multi-stage kill-chain rules (`recon → exploit → exfil`, `exploit → c2`), per-stage time windows, suppression, stale-state pruning, MITRE chain.
9. **Alerting (`siem/alert.py`, `response/channels.py`, `response/alerter.py`)** - severity routing, multi-channel (`console`, `jsonl`, mock `slack`/`email`/`syslog`), deduplication (300s), per-severity sliding-window rate limit.
10. **Automated Response (`response/firewall.py`, `responder_factory.py`)** - `WindowsFirewallBackend` (`netsh advfirewall`), `IptablesBackend`, `DryRunBackend`; allowlist (loopback/gateway/DNS), IP validation, idempotency, rate limit (20/min), max total blocks, TTL auto-unblock (600s), rollback on `close()`.
11. **Main Pipeline (`main.py`, `config.py`)** - YAML/CLI config, `PipelineContext`, graceful shutdown (`SIGINT`, plus `SIGTERM` on Unix), periodic TTL & state cleanup, runtime stats.
12. **Tests & Demo (`tests/`, `demo/`)** - ~120 unit + scenario tests, synthetic end-to-end demo (no admin), live attack simulator.

---
---

## Architecture

```
┌──────────────┐   ┌──────────┐   ┌───────────────┐   ┌──────────────┐
│  Capture     │──▶│   DPI    │──▶│  Detectors    │──▶│   SIEM /     │
│(scapy/Npcap) │   │ (L2-L7)  │   │ sig + anomaly │   │ correlation  │
└──────────────┘   └──────────┘   └───────────────┘   └──────┬───────┘
                                                              │
                                                       ┌──────▼───────┐
                                                       │  Response    │
                                                       │ alert/fwrule │
                                                       └──────────────┘
```

**Per-packet flow:**

```
capture → parse_frame (L2-L4) → enrich_packet (L7)
→ sig_engine.match_packet() + anomaly_detector.process()
→ Event → enrich_event → store.add()
→ correlator.process() → (Incident?)
→ alerter.alert_incident() + responder.respond_to_incident()
or: alert_event() [fallback for high-severity events without incident]
```

---

## Project Structure

```
Vigil/
├── capture/
│   ├── sniffer.py              # Capture (scapy + Npcap on Windows)
│   └── test_capture.py         # Manual capture test
├── core/
│   └── packet.py               # Packet dataclass (L2-L7 fields)
├── dpi/
│   ├── parser.py               # Ethernet / IPv4 / TCP / UDP parser
│   └── app_parsers.py          # HTTP, DNS, TLS SNI
├── signatures/
│   ├── aho_corasick.py         # Multi-pattern matcher O(n+m+z)
│   ├── rules.py                # Rule model + DSL parser
│   └── engine.py               # Signature engine + fast pattern
├── rules/
│   └── demo.rules              # Snort-style rules
├── anomaly/
│   ├── window.py               # SlidingWindow
│   ├── baseline.py             # EWMA baseline + z-score
│   ├── detectors.py            # PortScan, SynFlood, DNS, Exfil, Beaconing
│   └── detector.py             # AnomalyDetector aggregator
├── siem/
│   ├── event.py                # Event, Severity, NetworkContext, adapters
│   ├── enrichment.py           # GeoIP / threat intel (mock)
│   ├── store.py                # EventStore (ring buffer + JSONL + dedup)
│   ├── aggregator.py           # EventAggregator
│   ├── incident.py             # Incident model
│   ├── correlator.py           # Correlation state machine
│   ├── correlation_rules.py    # Kill-chain rules
│   └── alert.py                # Alert model + adapters
├── response/
│   ├── channels.py             # Console, JSONL, Slack/Email/Syslog (mock)
│   ├── alerter.py              # Routing, dedup, rate limit
│   ├── firewall.py             # Responder + DryRun/Windows/Iptables backends
│   └── responder_factory.py    # OS-aware backend factory
├── tests/
│   ├── conftest.py
│   ├── test_signatures.py
│   ├── test_anomaly.py
│   ├── test_event.py
│   ├── test_store.py
│   ├── test_correlator.py
│   ├── test_alerter.py
│   ├── test_firewall.py
│   ├── test_pipeline.py
│   └── test_scenario.py
├── demo/
│   ├── run_demo.py             # Synthetic end-to-end demo (no admin)
│   └── attack_simulator.py     # Live attack simulator
├── config.py                   # Config dataclass + YAML loader
├── main.py                     # Pipeline entry point + CLI
├── config.yaml                 # Example config
├── pytest.ini                  # pythonpath = .
├── test_anomaly_demo.py        # Standalone anomaly demo
├── test_firewall_demo.py       # Standalone firewall demo
└── README.md
```

---

## Windows Setup

### Requirements

1. **Python 3.10+**
2. **Npcap** - https://npcap.com/#download (keep *"Install Npcap in WinPcap API-compatible Mode"* checked)
3. **scapy** - `pip install scapy`
4. **Administrator PowerShell** - required only for live packet capture

### Install


cd D:\Luminix\Vigil
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install --upgrade pip
pip install scapy pyyaml pytest



If PowerShell blocks script activation:

Set-ExecutionPolicy -Scope CurrentUser RemoteSigned



### List available interfaces


python -c "from scapy.all import get_if_list, get_if_addr; [print(f'{i} -> {get_if_addr(i)}') for i in get_if_list() if get_if_addr(i) not in ('0.0.0.0', '')]"

---

## Quick Start

### 1. All tests (no admin needed)


pytest tests/ -v


All tests use synthetic packets + `DryRunBackend` - deterministic, no network, no admin.

### 2. Synthetic end-to-end demo (no admin needed)


python demo/run_demo.py


Simulates `port scan → SQL injection → DNS tunneling` and produces a `full_kill_chain` incident → CRITICAL alert → dry-run block → clean rollback.

### 3. Live capture (Administrator PowerShell)


python main.py --config config.yaml --dry-run


In another terminal generate traffic:

ping 8.8.8.8
curl.exe -s https://example.com > $null


### 4. Live attack simulator


python demo/attack_simulator.py --target 127.0.0.1


---

## Configuration (`config.yaml`)

yaml
interface: null           # null = scapy default (Windows-friendly)
promiscuous: true

home_net:
  - 192.168.0.0/16
  - 10.0.0.0/8

rules_file: rules/demo.rules
anomaly_enabled: true

store_ring_size: 10000
store_dedup_window: 5.0
store_retention: 3600.0
events_jsonl_path: logs/events.jsonl

correlation_enabled: true

alerting_enabled: true
alerting_dedup_window: 300.0
alerts_jsonl_path: logs/alerts.jsonl
alerting_console: true
alerting_slack_mock: false
alerting_email_mock: false
alerting_syslog_mock: false

response_enabled: true
response_dry_run: true    # false = real firewall (admin needed)
response_min_severity: HIGH
response_block_ttl: 600.0
response_max_per_minute: 20
response_max_total: 1000
response_allowlist:
  - 192.168.1.1
  - 8.8.8.8
  - 1.1.1.1

log_level: INFO
stats_interval_sec: 60.0


---

## CLI Reference
```
powershell
python main.py --config config.yaml
python main.py --iface "\Device\NPF_{...}" --rules rules/demo.rules --dry-run
python main.py --no-response --no-alerting
python main.py --debug
```
Flags: `--config/-c`, `--iface`, `--rules`, `--dry-run`, `--no-response`, `--no-correlation`, `--no-alerting`, `--debug`.

---

## Design Decisions

| Decision | Why                                                                           |
|---|-------------------------------------------------------------------------------|
| Python (not C/Rust) | Focus on algorithms, not raw performance                                      |
| scapy + Npcap (Windows) | Standard packet capture stack on Windows                                      |
| Manual L2-L4 parsing | Understand bytes underneath (IHL, offsets, endianness)                        |
| Custom rule engine | Understand how Snort/Suricata works under the hood                            |
| Aho-Corasick | Multi-pattern in `O(n+m+z)` - ~100× faster than linear                        |
| EWMA + z-score | Adapts to traffic trends; plain mean freezes over time                        |
| State machine correlation | `GROUP BY` loses order and per-stage windows; streaming needs per-event state |
| JSONL store | Append-only O(1), streaming, grep-friendly                                    |
| 3-level dedup | Event (store), Incident (correlator), Alert (alerter)                         |
| Dry-run response | Safe testing without admin; no self-lockout risk                              |
| Allowlist first | Fail-safe: never block loopback, gateway, DNS, self                           |
| `netsh` / `iptables` backends | Same ABC; OS chosen by factory                                                |

---

## Limitations

- **No TCP stream reassembly** - HTTP body split across packets and TLS 1.3 ClientHello > 1500 B (SNI) are not parsed.
- **No IPv4 fragment reassembly** - fragmented packets are not reassembled.
- **No TLS decryption** - only SNI + metadata (JA3 is future work).
- **Single-node, single-threaded** - no horizontal scaling or shared Redis state.
- **Python performance** - ~10–50k pps; 10 Gbps would need C/Rust/PF_RING.
- **Mock channels** - Slack/email/syslog are in-memory mocks in demo.
- **Mock GeoIP / threat intel** - dictionary lookup instead of MaxMind / API.

---

## Future Work

- TCP stream reassembly
- JA3 TLS fingerprinting
- ML anomaly detection (Isolation Forest / autoencoder)
- Distributed correlation (Redis state + Kafka)
- `nftables` / `ipset` backend for Linux
- Prometheus metrics + `/health` endpoint
- SIGHUP rule hot-reload
- REST API + Web dashboard
- PCAP replay mode (`--pcap file.pcap`)

---

## Interview Quick Reference

- **30s pitch:** Built a full NIDS/SOC pipeline from scratch in Python - raw capture, manual L2–L7 DPI, Aho-Corasick Snort-style signatures, EWMA anomaly detection, deduplicated SIEM store, state-machine kill-chain correlation with MITRE ATT&CK, multi-channel alerting, and allowlisted firewall response with dry-run and rollback.
- **Kill chain rule example:** `recon (T1046) → exploit (T1190) → exfil (T1048)` within per-stage windows (120s / 300s) → `full_kill_chain` CRITICAL incident.
- **Key trade-offs:** explainability over ML, state machine over SQL GROUP BY, streaming ring buffer + JSONL over SQLite, fail-safe allowlist + dry-run before real firewall changes.

---

## References

- Snort - https://www.snort.org/
- Suricata - https://suricata.io/
- MITRE ATT&CK - https://attack.mitre.org/
- Lockheed Martin Cyber Kill Chain
- TCP/IP Illustrated (Stevens)
- Aho-Corasick paper (1975)
- RFC 6298 (EWMA / TCP RTT estimation)

## License

MIT

---

