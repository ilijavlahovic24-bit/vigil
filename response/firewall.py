# response/firewall.py
"""
Automated firewall response - blocks attacker IPs.

Cross-platform design:
  - FirewallBackend (ABC): abstract block/unblock/is_blocked
  - DryRunBackend:         in-memory, safe for testing (no admin)
  - WindowsFirewallBackend: netsh advfirewall (Windows, requires admin)
  - IptablesBackend:       iptables (Linux, kept for reference)

FirewallResponder (main logic) is OS-agnostic:
  - Allowlist (loopback, gateway, DNS, self)
  - IP validation (ipaddress)
  - Rate limiting (max blocks/min)
  - Max total blocks
  - Idempotency (is_blocked check before block)
  - TTL (auto-unblock)
  - Rollback on close()
"""
from abc import ABC, abstractmethod
from collections import deque
from dataclasses import dataclass
from typing import Dict, List, Optional, Set
import ipaddress
import logging
import subprocess
import time

from siem.event import Severity
from siem.incident import Incident

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Backend abstraction
# ---------------------------------------------------------------------------

class FirewallBackend(ABC):
    @abstractmethod
    def block(self, ip: str) -> bool:
        ...

    @abstractmethod
    def unblock(self, ip: str) -> bool:
        ...

    @abstractmethod
    def is_blocked(self, ip: str) -> bool:
        ...


# ---------------------------------------------------------------------------
# Dry-run backend - in-memory, works everywhere (no admin)
# ---------------------------------------------------------------------------

class DryRunBackend(FirewallBackend):
    """
    In-memory backend for safe testing.
    Does not touch the real firewall - only tracks state and logs actions.
    """

    def __init__(self):
        self.blocked: Set[str] = set()
        self.actions: List[str] = []

    def block(self, ip: str) -> bool:
        self.blocked.add(ip)
        self.actions.append(f"BLOCK {ip}")
        return True

    def unblock(self, ip: str) -> bool:
        self.blocked.discard(ip)
        self.actions.append(f"UNBLOCK {ip}")
        return True

    def is_blocked(self, ip: str) -> bool:
        return ip in self.blocked


# ---------------------------------------------------------------------------
# Windows Firewall backend - netsh advfirewall
# ---------------------------------------------------------------------------

class WindowsFirewallBackend(FirewallBackend):
    """
    Windows Firewall backend via `netsh advfirewall`.

    Requires Administrator privileges for actual changes.

    Rule format:
      add:    netsh advfirewall firewall add rule name=NIDS_AUTO_<ip>
              dir=in action=block remoteip=<ip> enable=yes
      delete: netsh advfirewall firewall delete rule name=NIDS_AUTO_<ip>
      check:  netsh advfirewall firewall show rule name=NIDS_AUTO_<ip>

    Rule name sanitization:
      IP addresses contain '.' (IPv4) or ':' (IPv6) - replace with '_'
      because netsh rule names must not contain those characters.
    """

    RULE_PREFIX = "NIDS_AUTO_"

    def _rule_name(self, ip: str) -> str:
        """Builds a safe firewall rule name from an IP address."""
        safe = ip.replace(".", "_").replace(":", "_")
        return f"{self.RULE_PREFIX}{safe}"

    def _run(self, args: List[str]) -> subprocess.CompletedProcess:
        """
        Runs netsh advfirewall firewall <args>.
        Never uses shell=True - args are passed as a list.
        """
        cmd = ["netsh", "advfirewall", "firewall"] + args
        logger.debug("running: %s", " ".join(cmd))
        return subprocess.run(cmd, capture_output=True, text=True)

    def block(self, ip: str) -> bool:
        if self.is_blocked(ip):
            return True
        r = self._run([
            "add", "rule",
            f"name={self._rule_name(ip)}",
            "dir=in",
            "action=block",
            f"remoteip={ip}",
            "enable=yes",
        ])
        if r.returncode != 0:
            logger.error("netsh block failed for %s: %s", ip, r.stderr.strip())
            return False
        logger.info("Blocked %s (Windows Firewall)", ip)
        return True

    def unblock(self, ip: str) -> bool:
        r = self._run([
            "delete", "rule",
            f"name={self._rule_name(ip)}",
        ])
        if r.returncode != 0:
            logger.warning("netsh unblock failed for %s: %s", ip, r.stderr.strip())
            return False
        logger.info("Unblocked %s (Windows Firewall)", ip)
        return True

    def is_blocked(self, ip: str) -> bool:
        r = self._run([
            "show", "rule",
            f"name={self._rule_name(ip)}",
        ])
        # netsh returns 0 if rule exists, non-zero if not found
        return r.returncode == 0


# ---------------------------------------------------------------------------
# iptables backend - kept for Linux reference (not used on Windows)
# ---------------------------------------------------------------------------

class IptablesBackend(FirewallBackend):
    """
    Linux iptables backend.
    Kept for reference / for running the project on Linux.
    Not used on Windows.
    """

    CHAIN = "INPUT"
    COMMENT = "NIDS_AUTO"

    def _run(self, args: List[str]) -> subprocess.CompletedProcess:
        cmd = ["iptables", "-w"] + args
        return subprocess.run(cmd, capture_output=True, text=True)

    def block(self, ip: str) -> bool:
        if self.is_blocked(ip):
            return True
        r = self._run([
            "-I", self.CHAIN, "-s", ip,
            "-m", "comment", "--comment", self.COMMENT,
            "-j", "DROP",
        ])
        return r.returncode == 0

    def unblock(self, ip: str) -> bool:
        r = self._run([
            "-D", self.CHAIN, "-s", ip,
            "-m", "comment", "--comment", self.COMMENT,
            "-j", "DROP",
        ])
        return r.returncode == 0

    def is_blocked(self, ip: str) -> bool:
        r = self._run([
            "-C", self.CHAIN, "-s", ip,
            "-m", "comment", "--comment", self.COMMENT,
            "-j", "DROP",
        ])
        return r.returncode == 0


# ---------------------------------------------------------------------------
# Responder - main logic (OS-agnostic)
# ---------------------------------------------------------------------------

@dataclass
class BlockRecord:
    ip: str
    blocked_at: float
    expires_at: float
    reason: str
    incident_id: Optional[str] = None


class FirewallResponder:
    """
    Main response logic. Works with any FirewallBackend.

    Safety features:
      - Allowlist (loopback, gateway, DNS, self)
      - IP validation
      - Idempotency (no duplicate blocks)
      - Rate limiting (max blocks/min)
      - Max total blocks
      - TTL (auto-unblock)
      - Rollback on close()
    """

    def __init__(self,
                 backend: FirewallBackend,
                 allowlist: Optional[Set[str]] = None,
                 block_ttl_sec: float = 600.0,
                 max_blocks_per_minute: int = 20,
                 max_total_blocks: int = 1000,
                 min_severity: Severity = Severity.CRITICAL):
        self.backend = backend
        self.block_ttl = block_ttl_sec
        self.max_blocks_per_minute = max_blocks_per_minute
        self.max_total_blocks = max_total_blocks
        self.min_severity = min_severity

        # Always allow loopback + unspecified
        self.allowlist: Set[str] = set(allowlist or set())
        self.allowlist.update({"127.0.0.1", "::1", "0.0.0.0"})

        # State
        self._blocks: Dict[str, BlockRecord] = {}
        self._recent_blocks: deque = deque()
        self._stats = {
            "blocked": 0,
            "unblocked": 0,
            "skipped_allowlist": 0,
            "skipped_rate_limit": 0,
            "skipped_invalid": 0,
            "skipped_max_total": 0,
            "errors": 0,
        }

    # -- Allowlist --------------------------------------------------------

    def add_to_allowlist(self, ip: str) -> None:
        self.allowlist.add(ip)

    def _is_allowed(self, ip: str) -> bool:
        if ip in self.allowlist:
            return True
        try:
            addr = ipaddress.ip_address(ip)
            if addr.is_loopback or addr.is_unspecified:
                return True
        except ValueError:
            pass
        return False

    # -- Validation -------------------------------------------------------

    @staticmethod
    def _is_valid_ip(ip: str) -> bool:
        if not ip:
            return False
        try:
            ipaddress.ip_address(ip)
            return True
        except ValueError:
            return False

    # -- Rate limit -------------------------------------------------------

    def _rate_limit_ok(self, now: float) -> bool:
        cutoff = now - 60.0
        while self._recent_blocks and self._recent_blocks[0] < cutoff:
            self._recent_blocks.popleft()
        if len(self._recent_blocks) >= self.max_blocks_per_minute:
            return False
        self._recent_blocks.append(now)
        return True

    # -- Block / unblock --------------------------------------------------

    def block_ip(self, ip: str, reason: str = "",
                 incident_id: Optional[str] = None,
                 now: Optional[float] = None) -> bool:
        now = now if now is not None else time.time()

        # 1. Validate
        if not self._is_valid_ip(ip):
            self._stats["skipped_invalid"] += 1
            logger.warning("Invalid IP: %r", ip)
            return False

        # 2. Allowlist
        if self._is_allowed(ip):
            self._stats["skipped_allowlist"] += 1
            logger.info("Skipping allowlisted IP: %s", ip)
            return False

        # 3. Idempotency
        if ip in self._blocks:
            return True

        # 4. Max total
        if len(self._blocks) >= self.max_total_blocks:
            self._stats["skipped_max_total"] += 1
            logger.warning("Max total blocks reached (%d)", self.max_total_blocks)
            return False

        # 5. Rate limit
        if not self._rate_limit_ok(now):
            self._stats["skipped_rate_limit"] += 1
            logger.warning("Rate limit exceeded - skipping block of %s", ip)
            return False

        # 6. Backend
        ok = self.backend.block(ip)
        if not ok:
            self._stats["errors"] += 1
            return False

        self._blocks[ip] = BlockRecord(
            ip=ip,
            blocked_at=now,
            expires_at=now + self.block_ttl,
            reason=reason,
            incident_id=incident_id,
        )
        self._stats["blocked"] += 1
        return True

    def unblock_ip(self, ip: str) -> bool:
        if ip not in self._blocks:
            return False
        ok = self.backend.unblock(ip)
        if ok:
            del self._blocks[ip]
            self._stats["unblocked"] += 1
        else:
            self._stats["errors"] += 1
        return ok

    # -- TTL sweep --------------------------------------------------------

    def sweep_expired(self, now: Optional[float] = None) -> int:
        now = now if now is not None else time.time()
        expired = [ip for ip, rec in self._blocks.items() if rec.expires_at <= now]
        for ip in expired:
            self.unblock_ip(ip)
        return len(expired)

    # -- Incident integration ---------------------------------------------

    def respond_to_incident(self, incident: Incident,
                            now: Optional[float] = None) -> bool:
        if incident.severity < self.min_severity:
            return False
        if not incident.src_ip:
            return False
        now = now if now is not None else incident.created_at
        reason = f"incident:{incident.rule_name} severity={incident.severity.name}"
        return self.block_ip(
            incident.src_ip,
            reason=reason,
            incident_id=incident.id,
            now=now,
        )

    # -- Cleanup ----------------------------------------------------------

    def close(self) -> None:
        """Rollback: remove all rules this responder added."""
        logger.info("Closing FirewallResponder - unblocking %d IPs",
                    len(self._blocks))
        for ip in list(self._blocks.keys()):
            self.unblock_ip(ip)

    def stats(self) -> Dict[str, int]:
        return dict(self._stats)

    def blocked_ips(self) -> List[str]:
        return list(self._blocks.keys())

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()