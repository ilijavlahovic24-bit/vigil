# tests/test_firewall.py
"""
Unit tests for the Automated Response layer (Faza 10).

Works on any OS - tests use DryRunBackend (in-memory, no admin).
WindowsFirewallBackend is tested via mocking subprocess.run
(does not require admin, does not touch the real firewall).
"""
from unittest.mock import patch, MagicMock
import subprocess

from siem.event import Severity
from siem.incident import Incident
from response.firewall import (
    DryRunBackend,
    WindowsFirewallBackend,
    FirewallResponder,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def make_incident(ts=1000.0, src_ip="10.0.0.5",
                  severity=Severity.CRITICAL,
                  rule_name="full_kill_chain"):
    return Incident(
        timestamp=ts - 10,
        created_at=ts,
        rule_name=rule_name,
        severity=severity,
        src_ip=src_ip,
        description="test incident",
    )


# ---------------------------------------------------------------------------
# DryRunBackend
# ---------------------------------------------------------------------------

def test_dry_run_backend_block_unblock():
    backend = DryRunBackend()
    assert backend.block("10.0.0.5") is True
    assert backend.is_blocked("10.0.0.5") is True
    assert backend.unblock("10.0.0.5") is True
    assert backend.is_blocked("10.0.0.5") is False


# ---------------------------------------------------------------------------
# FirewallResponder
# ---------------------------------------------------------------------------

def test_responder_blocks_ip():
    responder = FirewallResponder(DryRunBackend())
    ok = responder.block_ip("10.0.0.5", reason="test", now=1000.0)
    assert ok is True
    assert "10.0.0.5" in responder.blocked_ips()
    assert responder.stats()["blocked"] == 1


def test_allowlist_blocks_blocking():
    responder = FirewallResponder(
        DryRunBackend(),
        allowlist={"192.168.1.1"},
    )
    assert responder.block_ip("192.168.1.1", now=1000.0) is False
    assert responder.stats()["skipped_allowlist"] == 1


def test_loopback_always_allowed():
    responder = FirewallResponder(DryRunBackend())
    assert responder.block_ip("127.0.0.1", now=1000.0) is False
    assert responder.block_ip("::1", now=1000.0) is False


def test_invalid_ip_rejected():
    responder = FirewallResponder(DryRunBackend())
    assert responder.block_ip("not-an-ip", now=1000.0) is False
    assert responder.block_ip("", now=1000.0) is False
    assert responder.block_ip("999.999.999.999", now=1000.0) is False
    assert responder.stats()["skipped_invalid"] == 3


def test_idempotent_block():
    responder = FirewallResponder(DryRunBackend())
    assert responder.block_ip("10.0.0.5", now=1000.0) is True
    # Second call - already blocked, counts as 1
    assert responder.block_ip("10.0.0.5", now=1001.0) is True
    assert responder.stats()["blocked"] == 1


def test_rate_limit():
    responder = FirewallResponder(
        DryRunBackend(),
        max_blocks_per_minute=2,
    )
    assert responder.block_ip("10.0.0.1", now=1000.0) is True
    assert responder.block_ip("10.0.0.2", now=1001.0) is True
    # Third within the same minute - rate limited
    assert responder.block_ip("10.0.0.3", now=1002.0) is False
    assert responder.stats()["skipped_rate_limit"] == 1
    # After 60s - passes again
    assert responder.block_ip("10.0.0.4", now=1065.0) is True


def test_max_total_blocks():
    responder = FirewallResponder(
        DryRunBackend(),
        max_total_blocks=2,
        max_blocks_per_minute=100,
    )
    assert responder.block_ip("10.0.0.1", now=1000.0) is True
    assert responder.block_ip("10.0.0.2", now=1000.1) is True
    assert responder.block_ip("10.0.0.3", now=1000.2) is False
    assert responder.stats()["skipped_max_total"] == 1


def test_ttl_sweep_unblocks_expired():
    responder = FirewallResponder(
        DryRunBackend(),
        block_ttl_sec=10.0,
        max_blocks_per_minute=100,
    )
    responder.block_ip("10.0.0.5", now=1000.0)
    assert "10.0.0.5" in responder.blocked_ips()

    # At 1005 - not expired yet
    assert responder.sweep_expired(now=1005.0) == 0
    assert "10.0.0.5" in responder.blocked_ips()

    # At 1011 - expired
    assert responder.sweep_expired(now=1011.0) == 1
    assert "10.0.0.5" not in responder.blocked_ips()
    assert responder.stats()["unblocked"] == 1


def test_respond_to_incident_only_critical():
    responder = FirewallResponder(
        DryRunBackend(),
        min_severity=Severity.CRITICAL,
    )
    # HIGH incident - not blocked
    inc_high = make_incident(severity=Severity.HIGH)
    assert responder.respond_to_incident(inc_high, now=1000.0) is False

    # CRITICAL - blocked
    inc_crit = make_incident(severity=Severity.CRITICAL)
    assert responder.respond_to_incident(inc_crit, now=1000.0) is True
    assert "10.0.0.5" in responder.blocked_ips()


def test_respond_to_incident_without_src_ip():
    responder = FirewallResponder(DryRunBackend())
    inc = Incident(
        timestamp=1000.0, created_at=1000.0,
        rule_name="test", severity=Severity.CRITICAL,
        src_ip=None,
    )
    assert responder.respond_to_incident(inc, now=1000.0) is False


def test_close_rollback():
    responder = FirewallResponder(
        DryRunBackend(),
        max_blocks_per_minute=100,
    )
    responder.block_ip("10.0.0.1", now=1000.0)
    responder.block_ip("10.0.0.2", now=1001.0)
    assert len(responder.blocked_ips()) == 2

    responder.close()
    assert responder.blocked_ips() == []
    assert responder.stats()["unblocked"] == 2


# ---------------------------------------------------------------------------
# WindowsFirewallBackend - command construction (mocked, no real netsh)
# ---------------------------------------------------------------------------

def test_windows_backend_block_command():
    """Verifies the exact netsh command for block()."""
    backend = WindowsFirewallBackend()

    fake = MagicMock(returncode=0, stdout="Ok.", stderr="")
    with patch("response.firewall.subprocess.run", return_value=fake) as mock_run:
        # Patch is_blocked to return False (so block() actually executes)
        with patch.object(backend, "is_blocked", return_value=False):
            ok = backend.block("10.0.0.5")

    assert ok is True
    args = mock_run.call_args[0][0]
    assert args[0] == "netsh"
    assert args[1] == "advfirewall"
    assert args[2] == "firewall"
    assert args[3] == "add"
    assert args[4] == "rule"
    # Rule name should contain sanitized IP (dots replaced by underscores)
    assert "name=NIDS_AUTO_10_0_0_5" in args
    assert "dir=in" in args
    assert "action=block" in args
    assert "remoteip=10.0.0.5" in args


def test_windows_backend_unblock_command():
    backend = WindowsFirewallBackend()
    fake = MagicMock(returncode=0, stdout="Deleted.", stderr="")
    with patch("response.firewall.subprocess.run", return_value=fake) as mock_run:
        ok = backend.unblock("10.0.0.5")

    assert ok is True
    args = mock_run.call_args[0][0]
    assert args[3] == "delete"
    assert args[4] == "rule"
    assert "name=NIDS_AUTO_10_0_0_5" in args


def test_windows_backend_is_blocked_returns_true_on_exit_zero():
    backend = WindowsFirewallBackend()
    fake = MagicMock(returncode=0, stdout="Rule exists.", stderr="")
    with patch("response.firewall.subprocess.run", return_value=fake):
        assert backend.is_blocked("10.0.0.5") is True


def test_windows_backend_is_blocked_returns_false_on_nonzero():
    backend = WindowsFirewallBackend()
    fake = MagicMock(returncode=1, stdout="No rules match.", stderr="")
    with patch("response.firewall.subprocess.run", return_value=fake):
        assert backend.is_blocked("10.0.0.5") is False


def test_windows_backend_rule_name_sanitizes_ipv4():
    backend = WindowsFirewallBackend()
    assert backend._rule_name("10.0.0.5") == "NIDS_AUTO_10_0_0_5"


def test_windows_backend_rule_name_sanitizes_ipv6():
    backend = WindowsFirewallBackend()
    name = backend._rule_name("2001:db8::1")
    assert name.startswith("NIDS_AUTO_")
    assert ":" not in name