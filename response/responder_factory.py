# response/responder_factory.py
"""
Factory - picks the right FirewallBackend for the current OS.
"""
import sys
from typing import Optional, Set

from siem.event import Severity
from response.firewall import (
    FirewallResponder,
    FirewallBackend,
    DryRunBackend,
    WindowsFirewallBackend,
    IptablesBackend,
)


def create_backend(dry_run: bool = True) -> FirewallBackend:
    """
    Returns the appropriate backend for the current platform.

    dry_run=True  -> DryRunBackend (in-memory, no admin, works everywhere)
    dry_run=False -> WindowsFirewallBackend on win32, IptablesBackend elsewhere
    """
    if dry_run:
        return DryRunBackend()
    if sys.platform == "win32":
        return WindowsFirewallBackend()
    return IptablesBackend()


def create_responder(dry_run: bool = True,
                     allowlist: Optional[Set[str]] = None,
                     block_ttl_sec: float = 600.0,
                     max_blocks_per_minute: int = 20,
                     min_severity: Severity = Severity.CRITICAL) -> FirewallResponder:
    """Creates a FirewallResponder with the right backend for the OS."""
    return FirewallResponder(
        backend=create_backend(dry_run=dry_run),
        allowlist=allowlist,
        block_ttl_sec=block_ttl_sec,
        max_blocks_per_minute=max_blocks_per_minute,
        min_severity=min_severity,
    )