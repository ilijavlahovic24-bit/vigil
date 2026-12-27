"""
SignatureEngine - loads rules and matches them over Packets.

Two modes:
- LINEAR: iterate through all rules, check each one (simple, slow)
- FAST_PATTERN: Aho-Corasick prefilter - checks only rules linearly
whose fast pattern appeared in the payload (Suricata style)

Default: FAST_PATTERN (if there is at least one rule with content).
"""

from dataclasses import dataclass, field
from typing import List, Optional, Dict, Set

from core.packet import Packet
from signatures.rules import Rule, parse_rule
from signatures.aho_corasick import AhoCorasick


@dataclass
class Detection:
    rule_sid: int
    rule_msg: str
    action: str
    priority: int
    classtype: str
    src_ip: Optional[str]
    dst_ip: Optional[str]
    src_port: Optional[int]
    dst_port: Optional[int]
    timestamp: float
    packet: Packet
    tags: List[str] = field(default_factory=list)


class SignatureEngine:
    def __init__(self, rules: List[Rule], use_fast_pattern: bool = True):
        self.rules = rules
        self.use_fast_pattern = use_fast_pattern

        self._ac: Optional[AhoCorasick] = None
        self._fp_rules: Dict[int, Rule] = {}
        self._always_check: List[Rule] = []

        if use_fast_pattern:
            self._build_ac()

    # ---------------------------------------------------------------------

    def _build_ac(self) -> None:
        ac = AhoCorasick()
        for idx, rule in enumerate(self.rules):
            fp = rule.fast_pattern()
            if fp:
                ac.add(fp.lower(), idx)
                self._fp_rules[idx] = rule
            else:
                self._always_check.append(rule)
        ac.build()
        self._ac = ac

    def load_rules_file(self, path: str, variables: Optional[Dict[str, str]] = None) -> None:
        """
        Loads rules from a .rules file (Snort/Suricata format).

        Rules can span multiple lines — we accumulate lines into a buffer
        until `parse_rule` succeeds (i.e. balanced parens and complete rule).
        Blank lines and `#` comments are skipped.
        """
        variables = variables or {}
        new_rules = []

        with open(path, "r", encoding="utf-8") as f:
            lines = f.readlines()

        buffer: list = []
        rule_start_line = 0
        MAX_RULE_LINES = 20  # safety cap for malformed rules

        for line_no, raw_line in enumerate(lines, 1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            if not buffer:
                rule_start_line = line_no

            buffer.append(stripped)
            rule_text = " ".join(buffer)

            try:
                rule = parse_rule(rule_text, variables)
            except Exception:
                # Rule not complete yet (missing closing paren etc.) — keep accumulating
                if len(buffer) >= MAX_RULE_LINES:
                    print(f"[rules] Error near line {rule_start_line}: "
                          f"could not parse rule after {MAX_RULE_LINES} lines")
                    buffer = []
                continue

            # Success — rule is complete
            new_rules.append(rule)
            buffer = []

        if buffer:
            print(f"[rules] Warning: incomplete rule starting at line {rule_start_line}")

        self.rules = new_rules
        self._fp_rules = {}
        self._always_check = []
        if self.use_fast_pattern:
            self._build_ac()

    # ---------------------------------------------------------------------

    def match_packet(self, pkt: Packet) -> List[Detection]:
        detections: List[Detection] = []
        seen_sids: Set[int] = set()

        if self.use_fast_pattern and self._ac is not None:
            if pkt.payload:
                payload_lower = pkt.payload.lower()
                for rule_idx in self._ac.search(payload_lower):
                    rule = self._fp_rules[rule_idx]
                    if rule.sid in seen_sids:
                        continue
                    if rule.match(pkt):
                        detections.append(self._make_detection(rule, pkt))
                        seen_sids.add(rule.sid)

            for rule in self._always_check:
                if rule.sid in seen_sids:
                    continue
                if rule.match(pkt):
                    detections.append(self._make_detection(rule, pkt))
                    seen_sids.add(rule.sid)
        else:
            for rule in self.rules:
                if rule.match(pkt):
                    detections.append(self._make_detection(rule, pkt))

        return detections

    # ---------------------------------------------------------------------

    def _make_detection(self, rule: Rule, pkt: Packet) -> Detection:
        tags = []
        if rule.classtype:
            tags.append(rule.classtype)
        if pkt.app_proto:
            tags.append(pkt.app_proto.lower())
        return Detection(
            rule_sid=rule.sid,
            rule_msg=rule.msg,
            action=rule.action,
            priority=rule.priority,
            classtype=rule.classtype,
            src_ip=pkt.src_ip,
            dst_ip=pkt.dst_ip,
            src_port=pkt.src_port,
            dst_port=pkt.dst_port,
            timestamp=pkt.timestamp,
            packet=pkt,
            tags=tags,
        )