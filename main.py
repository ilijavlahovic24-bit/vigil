# main.py
"""
Main pipeline - wires all modules into a single execution flow.

Per-packet flow:
  capture -> parse_frame (L2-L4) -> enrich_packet (L7)
  -> sig_engine.match_packet() + anomaly_detector.process()
  -> Event -> enrich_event -> store.add()
  -> correlator.process() -> (Incident?)
  -> alerter.alert_incident() + responder.respond_to_incident()
  -> or: alert_event() (fallback for high-severity events without incident)

Cross-platform:
  - Windows: scapy capture, WindowsFirewallBackend (or dry-run)
  - Linux:   AF_PACKET capture, IptablesBackend (or dry-run)

Usage:
  python main.py --config config.yaml --dry-run
  python main.py --iface eth0 --rules rules/demo.rules --dry-run
"""
import argparse
import ipaddress
import logging
import signal
import sys
import threading
import time
from typing import Iterable, List, Optional

from capture.sniffer import capture
from core.packet import Packet
from signatures.engine import SignatureEngine
from anomaly.detector import AnomalyDetector
from siem.event import (
    Event, Severity, event_from_detection, event_from_anomaly,
)
from siem.enrichment import enrich_event
from siem.store import EventStore
from siem.correlator import Correlator
from siem.correlation_rules import DEFAULT_RULES
from response.alerter import Alerter
from response.channels import (
    ConsoleChannel, JsonlChannel, SlackChannel, EmailChannel, SyslogChannel,
)
from response.firewall import FirewallResponder
from response.responder_factory import create_backend
from config import Config, load_config

logger = logging.getLogger("nids")


# ---------------------------------------------------------------------------
# PipelineContext - all components + runtime state
# ---------------------------------------------------------------------------

class PipelineContext:
    def __init__(self, config: Config,
                 sig_engine: SignatureEngine,
                 anomaly_detector: AnomalyDetector,
                 store: EventStore,
                 correlator: Optional[Correlator],
                 alerter: Optional[Alerter],
                 responder: Optional[FirewallResponder],
                 response_min_severity: Severity,
                 stats_interval: float):
        self.config = config
        self.sig_engine = sig_engine
        self.anomaly_detector = anomaly_detector
        self.store = store
        self.correlator = correlator
        self.alerter = alerter
        self.responder = responder
        self.response_min_severity = response_min_severity
        self.stats_interval = stats_interval

        # Runtime
        self.stop_event = threading.Event()
        self._last_cleanup = time.time()
        self._packets = 0
        self._detections = 0
        self._incidents = 0
        self._alerts = 0
        self._blocks = 0

    def close(self) -> None:
        """
        Graceful cleanup - finalize store, close channels, rollback firewall.
        Called on shutdown (KeyboardInterrupt or signal).
        """
        if self.store:
            self.store.close()
        if self.alerter:
            self.alerter.close()
        if self.responder:
            self.responder.close()


# ---------------------------------------------------------------------------
# Builder - construct components from config
# ---------------------------------------------------------------------------

def _make_home_net_check(home_net: List[str]):
    """Returns callable(ip) -> bool - is the IP in home_net."""
    networks = [ipaddress.ip_network(n, strict=False) for n in home_net]

    def is_home(ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
            return any(addr in net for net in networks)
        except ValueError:
            return False

    return is_home


def _load_rules(rules_file: str, config: Config) -> SignatureEngine:
    variables = {
        "$HOME_NET": ",".join(config.home_net),
        "$EXTERNAL_NET": "any",
        "$HTTP_PORTS": "80,8080,8000,8888",
    }
    engine = SignatureEngine([], use_fast_pattern=True)
    engine.load_rules_file(rules_file, variables)
    return engine


def _build_channels(config: Config) -> list:
    channels = []
    if config.alerting_console:
        channels.append(ConsoleChannel())
    if config.alerts_jsonl_path:
        channels.append(JsonlChannel(config.alerts_jsonl_path))
    if config.alerting_slack_mock:
        channels.append(SlackChannel(mock=True))
    if config.alerting_email_mock:
        channels.append(EmailChannel(mock=True))
    if config.alerting_syslog_mock:
        channels.append(SyslogChannel(mock=True))
    return channels


def build_pipeline(config: Config) -> PipelineContext:
    """Constructs all components from config."""
    # Signature engine
    if config.rules_file:
        sig_engine = _load_rules(config.rules_file, config)
    else:
        sig_engine = SignatureEngine([], use_fast_pattern=True)

    # Anomaly detector
    is_home = _make_home_net_check(config.home_net)
    anomaly_detector = AnomalyDetector(
        is_home_net_fn=is_home,
        enable_statistical=config.anomaly_enabled,
    )

    # Store
    store = EventStore(
        ring_size=config.store_ring_size,
        dedup_window_sec=config.store_dedup_window,
        retention_sec=config.store_retention,
        jsonl_path=config.events_jsonl_path,
    )

    # Correlator
    correlator = Correlator(DEFAULT_RULES) if config.correlation_enabled else None

    # Alerter
    alerter = None
    if config.alerting_enabled:
        alerter = Alerter(
            channels=_build_channels(config),
            dedup_window_sec=config.alerting_dedup_window,
        )

    # Responder - OS-aware backend via factory
    response_min_severity = Severity.from_string(config.response_min_severity)
    responder = None
    if config.response_enabled:
        backend = create_backend(dry_run=config.response_dry_run)
        responder = FirewallResponder(
            backend=backend,
            allowlist=set(config.response_allowlist),
            block_ttl_sec=config.response_block_ttl,
            max_blocks_per_minute=config.response_max_per_minute,
            max_total_blocks=config.response_max_total,
            min_severity=response_min_severity,
        )

    return PipelineContext(
        config=config,
        sig_engine=sig_engine,
        anomaly_detector=anomaly_detector,
        store=store,
        correlator=correlator,
        alerter=alerter,
        responder=responder,
        response_min_severity=response_min_severity,
        stats_interval=config.stats_interval_sec,
    )


# ---------------------------------------------------------------------------
# Processing
# ---------------------------------------------------------------------------

def _process_event(ev: Event, ctx: PipelineContext) -> None:
    """
    Handles one Event: enrich -> store -> correlate -> alert/respond.
    Single entry point for both signature and anomaly events.
    """
    enrich_event(ev)
    ctx.store.add(ev)

    incidents = ctx.correlator.process(ev) if ctx.correlator else []

    if incidents:
        for inc in incidents:
            ctx._incidents += 1
            ctx.store.add(inc.to_event())
            if ctx.alerter:
                alert = ctx.alerter.alert_incident(inc)
                if alert:
                    ctx._alerts += 1
            if ctx.responder and inc.severity >= ctx.response_min_severity:
                if ctx.responder.respond_to_incident(inc):
                    ctx._blocks += 1
    else:
        # No incident - event-level alert (fallback for high-severity events)
        if ctx.alerter:
            alert = ctx.alerter.alert_event(ev)
            if alert:
                ctx._alerts += 1


def process_packet(pkt: Packet, ctx: PipelineContext) -> None:
    """Processes one packet through the full pipeline."""
    ctx._packets += 1

    # Signature detections
    for det in ctx.sig_engine.match_packet(pkt):
        ctx._detections += 1
        _process_event(event_from_detection(det), ctx)

    # Anomaly detections
    for alert in ctx.anomaly_detector.process(pkt):
        ctx._detections += 1
        _process_event(event_from_anomaly(alert), ctx)


# ---------------------------------------------------------------------------
# Main loop
# ---------------------------------------------------------------------------

def _cleanup(ctx: PipelineContext, now: float) -> None:
    """Periodic cleanup - TTL sweep + stale state prune."""
    if ctx.responder:
        ctx.responder.sweep_expired(now)
    if ctx.correlator:
        ctx.correlator.prune_all(now)


def _log_stats(ctx: PipelineContext) -> None:
    logger.info(
        "Stats: packets=%d detections=%d events=%d incidents=%d alerts=%d blocks=%d",
        ctx._packets, ctx._detections, ctx.store.count(),
        ctx._incidents, ctx._alerts, ctx._blocks,
    )


def run_pipeline(packet_source: Iterable[Packet], ctx: PipelineContext) -> None:
    """
    Main loop: consumes packets, processes, periodic cleanup + stats.

    packet_source is any iterable of Packet - either capture() (live) or
    a list in tests. This is dependency injection - the pipeline does not
    know where packets come from.
    """
    for pkt in packet_source:
        if ctx.stop_event.is_set():
            break
        process_packet(pkt, ctx)

        now = time.time()
        if now - ctx._last_cleanup >= ctx.stats_interval:
            _cleanup(ctx, now)
            _log_stats(ctx)
            ctx._last_cleanup = now


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_args():
    p = argparse.ArgumentParser(description="NIDS pipeline")
    p.add_argument("--config", "-c", help="YAML config file")
    p.add_argument("--iface", help="Network interface (None = default)")
    p.add_argument("--rules", help="Signature rules file")
    p.add_argument("--dry-run", action="store_true",
                   help="Force dry-run response (no real firewall changes)")
    p.add_argument("--no-response", action="store_true", help="Disable response")
    p.add_argument("--no-correlation", action="store_true", help="Disable correlation")
    p.add_argument("--no-alerting", action="store_true", help="Disable alerting")
    p.add_argument("--debug", action="store_true", help="Debug logging")
    return p.parse_args()


def main():
    args = parse_args()
    log_level = logging.DEBUG if args.debug else logging.INFO
    logging.basicConfig(
        level=log_level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    config = load_config(
        path=args.config,
        interface=args.iface,
        rules_file=args.rules,
        response_dry_run=True if args.dry_run else None,
        response_enabled=False if args.no_response else None,
        correlation_enabled=False if args.no_correlation else None,
        alerting_enabled=False if args.no_alerting else None,
    )

    logger.info("Starting NIDS pipeline")
    logger.info("  Platform:     %s", sys.platform)
    logger.info("  Interface:    %s", config.interface or "(default)")
    logger.info("  Rules file:   %s", config.rules_file)
    logger.info("  Response:     %s (dry-run=%s)",
                config.response_enabled, config.response_dry_run)
    logger.info("  Correlation:  %s", config.correlation_enabled)
    logger.info("  Alerting:     %s", config.alerting_enabled)

    ctx = build_pipeline(config)
    logger.info("  Rules loaded: %d", len(ctx.sig_engine.rules))

    def _on_signal(signum, frame):
        logger.info("Signal %d - stopping", signum)
        ctx.stop_event.set()

    # SIGINT (Ctrl-C) works on both Windows and Linux
    signal.signal(signal.SIGINT, _on_signal)
    # SIGTERM on Linux (kill, systemd stop)
    # On Windows SIGTERM behaves differently - skip it
    if sys.platform != "win32":
        signal.signal(signal.SIGTERM, _on_signal)

    try:
        source = capture(
            iface=config.interface,
            promisc=config.promiscuous,
            stop_event=ctx.stop_event,
        )
        run_pipeline(source, ctx)
    except KeyboardInterrupt:
        logger.info("Interrupted by user")
    finally:
        logger.info("Shutting down...")
        _log_stats(ctx)
        ctx.close()
        logger.info("Shutdown complete")


if __name__ == "__main__":
    main()