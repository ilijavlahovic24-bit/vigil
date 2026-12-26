"""
Rule model + parser for Snort/Suricata-style DSL.

Components:
- NetworkMatcher — matches IP address against CIDR / list / any / negation
- PortMatcher — matches port against number / range / any / negation
- ContentCondition — one `content:"..."` with options (nocase/depth/offset/buffer)
- PcreCondition — one `pcre:"/regex/flags"`
- Rule — all together: header + options + match() method
- parse_rule() — parses a single line of DSL into a Rule object
"""

from dataclasses import dataclass, field
from typing import Optional, List, Dict, Set
import ipaddress
import re


# ---------------------------------------------------------------------------
# Buffer extraction — gde se content matchuje
# ---------------------------------------------------------------------------

def get_buffer(pkt, buffer_name: str) -> Optional[bytes]:
    if buffer_name == "payload":
        return pkt.payload if pkt.payload else None

    if pkt.app_proto == "HTTP":
        if buffer_name == "http_uri":
            uri = pkt.app_data.get("uri")
            return uri.encode("latin-1") if uri else None
        if buffer_name == "http_header":
            hdrs = pkt.app_data.get("headers", {})
            if not hdrs:
                return None
            return ("\r\n".join(f"{k}: {v}" for k, v in hdrs.items())).encode("latin-1")
        if buffer_name == "http_host":
            host = pkt.app_data.get("host")
            return host.encode("latin-1") if host else None
        if buffer_name == "http_user_agent":
            ua = pkt.app_data.get("user_agent")
            return ua.encode("latin-1") if ua else None

    if pkt.app_proto == "DNS" and buffer_name == "dns_query":
        qname = pkt.app_data.get("qname")
        return qname.encode("ascii") if qname else None

    if pkt.app_proto == "TLS" and buffer_name == "tls_sni":
        sni = pkt.app_data.get("sni")
        return sni.encode("ascii") if sni else None

    return None


# ---------------------------------------------------------------------------
# Network / Port matchers
# ---------------------------------------------------------------------------

class NetworkMatcher:
    def __init__(self, expr: str):
        self.negate = False
        if expr.startswith("!"):
            self.negate = True
            expr = expr[1:]
        self.any = expr.lower() == "any"
        self.networks = []
        if not self.any:
            for part in expr.split(","):
                part = part.strip()
                if part:
                    self.networks.append(ipaddress.ip_network(part, strict=False))

    def match(self, ip_str: Optional[str]) -> bool:
        if self.any:
            result = True
        elif not ip_str:
            return False
        else:
            ip = ipaddress.ip_address(ip_str)
            result = any(ip in net for net in self.networks)
        return not result if self.negate else result


class PortMatcher:
    def __init__(self, expr: str):
        self.negate = False
        if expr.startswith("!"):
            self.negate = True
            expr = expr[1:]
        self.any = expr.lower() == "any"
        self.ranges: List[tuple] = []
        if not self.any:
            for part in expr.split(","):
                part = part.strip()
                if ":" in part:
                    lo, hi = part.split(":")
                    self.ranges.append((int(lo), int(hi)))
                elif part:
                    p = int(part)
                    self.ranges.append((p, p))

    def match(self, port: Optional[int]) -> bool:
        if self.any:
            result = True
        elif port is None:
            return False
        else:
            result = any(lo <= port <= hi for lo, hi in self.ranges)
        return not result if self.negate else result


# ---------------------------------------------------------------------------
# Content / PCRE conditions
# ---------------------------------------------------------------------------

@dataclass
class ContentCondition:
    pattern: bytes
    buffer: str = "payload"
    nocase: bool = False
    depth: Optional[int] = None
    offset: int = 0

    def __post_init__(self):
        self._pattern_for_match = self.pattern.lower() if self.nocase else self.pattern

    def match(self, pkt) -> bool:
        data = get_buffer(pkt, self.buffer)
        if data is None:
            return False
        if self.offset:
            data = data[self.offset:]
        if self.depth is not None:
            data = data[:self.depth]
        if self.nocase:
            data = data.lower()
        return self._pattern_for_match in data


@dataclass
class PcreCondition:
    regex: re.Pattern
    buffer: str = "payload"

    def match(self, pkt) -> bool:
        data = get_buffer(pkt, self.buffer)
        if data is None:
            return False
        return bool(self.regex.search(data))


# ---------------------------------------------------------------------------
# Rule
# ---------------------------------------------------------------------------

@dataclass
class Rule:
    action: str
    protocol: str
    src_net: NetworkMatcher
    src_port: PortMatcher
    direction: str
    dst_net: NetworkMatcher
    dst_port: PortMatcher
    msg: str = ""
    sid: int = 0
    rev: int = 1
    priority: int = 3
    classtype: str = ""
    contents: List[ContentCondition] = field(default_factory=list)
    pcres: List[PcreCondition] = field(default_factory=list)

    def _pkt_proto(self, pkt) -> str:
        return {6: "tcp", 17: "udp", 1: "icmp"}.get(pkt.ip_proto, "ip")

    def _match_header(self, pkt) -> bool:
        proto = self._pkt_proto(pkt)
        if self.protocol not in ("any", proto):
            return False

        # Forward: src_net:src_port -> dst_net:dst_port
        forward = (
            self.src_net.match(pkt.src_ip) and
            self.src_port.match(pkt.src_port) and
            self.dst_net.match(pkt.dst_ip) and
            self.dst_port.match(pkt.dst_port)
        )
        if forward:
            return True

        # Reverse
        if self.direction == "<>":
            reverse = (
                self.dst_net.match(pkt.src_ip) and
                self.dst_port.match(pkt.src_port) and
                self.src_net.match(pkt.dst_ip) and
                self.src_port.match(pkt.dst_port)
            )
            return reverse

        return False

    def match(self, pkt) -> bool:
        if not self._match_header(pkt):
            return False

        for c in self.contents:
            if not c.match(pkt):
                return False

        for p in self.pcres:
            if not p.match(pkt):
                return False

        return True

    def fast_pattern(self) -> Optional[bytes]:

        if not self.contents:
            return None
        # Prefer payload-level content (can be found in raw bytes)
        payload_contents = [c for c in self.contents if c.buffer == "payload"]
        candidates = payload_contents or self.contents
        longest = max(candidates, key=lambda c: len(c.pattern))
        return longest.pattern.lower() if longest.nocase else longest.pattern


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

RULE_RE = re.compile(
    r'^(\w+)\s+(\w+)\s+(\S+)\s+(\S+)\s+(->|<>)\s+(\S+)\s+(\S+)\s+\((.*)\)\s*$',
    re.DOTALL,
)


def expand_variables(line: str, variables: Dict[str, str]) -> str:
    """Zamenjuje $VAR vrednostima (najduži ključ prvo, da $HOME_NET ne pojede $HOME)."""
    for name in sorted(variables.keys(), key=len, reverse=True):
        line = line.replace(name, variables[name])
    return line


def split_options(s: str) -> List[str]:
    """
    Splits the option string by ';', respecting quotes.
    'msg: "foo; bar"; content:"a";' -> ['msg:"foo; bar"', 'content:"a"']
    """
    parts, cur = [], []
    in_quotes = False
    for ch in s:
        if ch == '"':
            in_quotes = not in_quotes
            cur.append(ch)
        elif ch == ';' and not in_quotes:
            parts.append(''.join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append(''.join(cur).strip())
    return [p for p in parts if p]


def unescape_content(s: str) -> bytes:
    """
    Decodes Snort content escape sequences:
    \\xNN — hex byte
    |NN NN| — inline hex
    \\n, \\r, \\t, \\\\, \\" — standard
    the rest — literally
    """
    result = bytearray()
    i = 0
    while i < len(s):
        if s[i] == '|':
            end = s.find('|', i + 1)
            if end > i:
                hex_str = s[i + 1:end].replace(" ", "")
                try:
                    result.extend(bytes.fromhex(hex_str))
                    i = end + 1
                    continue
                except ValueError:
                    pass
        if s[i] == '\\' and i + 1 < len(s):
            nxt = s[i + 1]
            if nxt == 'x' and i + 3 < len(s):
                try:
                    result.append(int(s[i + 2:i + 4], 16))
                    i += 4
                    continue
                except ValueError:
                    pass
            elif nxt == 'n':
                result.append(0x0A); i += 2; continue
            elif nxt == 'r':
                result.append(0x0D); i += 2; continue
            elif nxt == 't':
                result.append(0x09); i += 2; continue
            elif nxt == '\\':
                result.append(0x5C); i += 2; continue
            elif nxt == '"':
                result.append(0x22); i += 2; continue
        result.append(ord(s[i]))
        i += 1
    return bytes(result)


def parse_pcre(value: str) -> Optional[PcreCondition]:
    """Parse'/regex/flags' -> PcreCondition."""
    if not value.startswith("/"):
        return None
    last_slash = value.rfind("/")
    if last_slash <= 0:
        return None
    pattern = value[1:last_slash]
    flags_str = value[last_slash + 1:]

    flags = 0
    if "i" in flags_str:
        flags |= re.IGNORECASE
    if "s" in flags_str:
        flags |= re.DOTALL
    if "m" in flags_str:
        flags |= re.MULTILINE

    try:
        return PcreCondition(regex=re.compile(pattern.encode("latin-1"), flags))
    except re.error:
        return None


def parse_rule(line: str, variables: Dict[str, str] = None) -> Rule:
    """Parse one line from DSL-a into Rule."""
    variables = variables or {}
    line = expand_variables(line.strip(), variables)

    m = RULE_RE.match(line)
    if not m:
        raise ValueError(f"Not a rule: {line[:80]}...")

    action, proto, src_net, src_port, direction, dst_net, dst_port, opts_str = m.groups()

    rule = Rule(
        action=action,
        protocol=proto.lower(),
        src_net=NetworkMatcher(src_net),
        src_port=PortMatcher(src_port),
        direction=direction,
        dst_net=NetworkMatcher(dst_net),
        dst_port=PortMatcher(dst_port),
    )

    current_buffer = "payload"
    last_content: Optional[ContentCondition] = None

    for part in split_options(opts_str):
        if ":" in part:
            name, _, value = part.partition(":")
            name = name.strip()
            value = value.strip()
            # Remove quotes
            if value.startswith('"') and value.endswith('"'):
                inner = value[1:-1]
            else:
                inner = value
        else:
            name = part.strip()
            value = None
            inner = None

        if name == "msg":
            rule.msg = inner
        elif name == "sid":
            rule.sid = int(inner)
        elif name == "rev":
            rule.rev = int(inner)
        elif name == "priority":
            rule.priority = int(inner)
        elif name == "classtype":
            rule.classtype = inner

        # Sticky buffer keywords
        elif name in ("http_uri", "http_header", "http_host",
                      "http_user_agent", "dns_query", "tls_sni"):
            current_buffer = name

        elif name == "content":
            cond = ContentCondition(
                pattern=unescape_content(inner),
                buffer=current_buffer,
            )
            rule.contents.append(cond)
            last_content = cond

        # Content modifikators (after content)
        elif name == "nocase":
            if last_content is not None:
                last_content.nocase = True
                last_content._pattern_for_match = last_content.pattern.lower()
        elif name == "depth":
            if last_content is not None:
                last_content.depth = int(inner)
        elif name == "offset":
            if last_content is not None:
                last_content.offset = int(inner)

        elif name == "pcre":
            pc = parse_pcre(inner)
            if pc is not None:
                pc.buffer = current_buffer
                rule.pcres.append(pc)
    return rule