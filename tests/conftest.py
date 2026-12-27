# tests/conftest.py
"""
Shared pytest fixtures for scenario tests.
"""
import pytest
from config import Config


@pytest.fixture
def scenario_config():
    """
    Config for scenario tests — synthetic, no console output.

    - home_net: 10.0.0.0/24 (matches our synthetic src IPs)
    - alerting: mock Slack channel only (no console noise, no file I/O)
    - response: dry-run (in-memory, no real firewall)
    """
    return Config(
        interface=None,                 # None = scapy default (Windows-friendly)
        home_net=["10.0.0.0/24"],
        rules_file=None,                # tests override sig_engine as needed
        correlation_enabled=True,
        alerting_enabled=True,
        alerting_console=False,         # no console noise
        alerting_slack_mock=True,       # mock channel — "sends" without output
        alerting_email_mock=False,
        alerting_syslog_mock=False,
        response_enabled=True,
        response_dry_run=True,          # in-memory backend — no admin
        response_min_severity="CRITICAL",
        response_max_per_minute=100,    # high for tests
        response_max_total=1000,
    )