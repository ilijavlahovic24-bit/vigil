"""
Specific detectors for known attack classes.

Each detector:
- Receives one Packet
- Returns Optional[AnomalyAlert] (or None)
- Has internal state (SlidingWindow / deque / dict)

All detectors are stateful - they must see the entire stream, not just an individual packet.
"""

from dataclasses import dataclass, field
from collections import defaultdict, deque
from typing import Optional, List, Dict, Tuple
import math

from core.packet import Packet
from anomaly.window import SlidingWindow


# TCP flag konstante
TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20


@dataclass
class AnomalyAlert:
    detector: str           # "port_scan" | "syn_flood" | ...
    severity: str           # "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
    src_ip: Optional[str]
    dst_ip: Optional[str]
    timestamp: float
    description: str
    metric_value: float
    metric_threshold: float
    packet: Packet
    tags: List[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Port scan detector
# ---------------------------------------------------------------------------

class PortScanDetector:
    # Detect port scan: one src IP -> many unique dst ports in window.
    def __init__(self, window_sec: float = 60.0, threshold: int = 15):
        self.window_sec = window_sec
        self.threshold = threshold
        # src_ip -> SlidingWindow(dst_port)
        self._windows: Dict[str, SlidingWindow] = defaultdict(
            lambda: SlidingWindow(window_sec)
        )
        # Which we have already alarmed in the window (so as not to duplicate)
        self._alerted_at: Dict[str, float] = {}

    def process(self, pkt: Packet) -> Optional[AnomalyAlert]:
        if not pkt.src_ip or not pkt.dst_port or pkt.ip_proto != 6:
            return None

        w = self._windows[pkt.src_ip]
        w.add(pkt.timestamp, pkt.dst_port)

        # Deduplication of alerts - one alert per src in the window
        last = self._alerted_at.get(pkt.src_ip)
        if last and pkt.timestamp - last < self.window_sec:
            return None

        unique_ports = set(w.all())
        if len(unique_ports) >= self.threshold:
            self._alerted_at[pkt.src_ip] = pkt.timestamp
            return AnomalyAlert(
                detector="port_scan",
                severity="MEDIUM",
                src_ip=pkt.src_ip,
                dst_ip=pkt.dst_ip,
                timestamp=pkt.timestamp,
                description=(f"Port scan: {pkt.src_ip} je pristupio "
                             f"{len(unique_ports)} portova u {self.window_sec}s"),
                metric_value=float(len(unique_ports)),
                metric_threshold=float(self.threshold),
                packet=pkt,
                tags=["recon", "mitre:T1046"],
            )
        return None


# ---------------------------------------------------------------------------
# SYN flood detector
# ---------------------------------------------------------------------------

class SynFloodDetector:
    #Detects SYN flood: many SYN-only packets from one src in a window.
    def __init__(self, window_sec: float = 10.0, threshold: int = 50):
        self.window_sec = window_sec
        self.threshold = threshold
        # src_ip -> SlidingWindow(1 per SYN-only paket)
        self._windows: Dict[str, SlidingWindow] = defaultdict(
            lambda: SlidingWindow(window_sec)
        )
        self._alerted_at: Dict[str, float] = {}

    def process(self, pkt: Packet) -> Optional[AnomalyAlert]:
        if pkt.ip_proto != 6 or pkt.tcp_flags is None:
            return None
        # SYN-only = SYN set, ACK not set
        if not (pkt.tcp_flags & TCP_SYN):
            return None
        if pkt.tcp_flags & TCP_ACK:
            return None  # SYN-ACK, nije flood

        w = self._windows[pkt.src_ip]
        w.add(pkt.timestamp)

        last = self._alerted_at.get(pkt.src_ip)
        if last and pkt.timestamp - last < self.window_sec:
            return None

        if w.count() >= self.threshold:
            self._alerted_at[pkt.src_ip] = pkt.timestamp
            return AnomalyAlert(
                detector="syn_flood",
                severity="HIGH",
                src_ip=pkt.src_ip,
                dst_ip=pkt.dst_ip,
                timestamp=pkt.timestamp,
                description=(f"SYN flood: {w.count()} SYN-only paketa "
                             f"od {pkt.src_ip} u {self.window_sec}s"),
                metric_value=float(w.count()),
                metric_threshold=float(self.threshold),
                packet=pkt,
                tags=["dos", "mitre:T1498"],
            )
        return None


# ---------------------------------------------------------------------------
# DNS tunneling detector
# ---------------------------------------------------------------------------

class DnsTunnelingDetector:
    """
    Detects DNS tunneling:
    - long query names (> threshold)
    - many TXT prompts in the window
    """
    def __init__(self, window_sec: float = 60.0,
                 qname_len_threshold: int = 60,
                 txt_count_threshold: int = 10):
        self.window_sec = window_sec
        self.qname_len_threshold = qname_len_threshold
        self.txt_count_threshold = txt_count_threshold
        # src_ip -> SlidingWindow(qname_len) za sve query-je
        self._qname_windows: Dict[str, SlidingWindow] = defaultdict(
            lambda: SlidingWindow(window_sec)
        )
        # src_ip -> SlidingWindow(1 per TXT)
        self._txt_windows: Dict[str, SlidingWindow] = defaultdict(
            lambda: SlidingWindow(window_sec)
        )
        self._alerted_at: Dict[str, float] = {}

    def process(self, pkt: Packet) -> Optional[AnomalyAlert]:
        if pkt.app_proto != "DNS":
            return None
        if pkt.app_data.get("is_response"):
            return None  # pratimo samo query-je

        qname = pkt.app_data.get("qname", "")
        qname_len = len(qname)
        qtype_name = pkt.app_data.get("qtype_name", "")

        self._qname_windows[pkt.src_ip].add(pkt.timestamp, qname_len)
        if qtype_name == "TXT":
            self._txt_windows[pkt.src_ip].add(pkt.timestamp)

        last = self._alerted_at.get(pkt.src_ip)
        if last and pkt.timestamp - last < self.window_sec:
            return None

        w = self._qname_windows[pkt.src_ip]
        max_len = max(w.all()) if w.count() else 0
        txt_count = self._txt_windows[pkt.src_ip].count()

        # Trigger 1: double qname
        if qname_len >= self.qname_len_threshold:
            self._alerted_at[pkt.src_ip] = pkt.timestamp
            return AnomalyAlert(
                detector="dns_tunneling",
                severity="HIGH",
                src_ip=pkt.src_ip,
                dst_ip=pkt.dst_ip,
                timestamp=pkt.timestamp,
                description=(f"DNS tunneling: qname len={qname_len} "
                             f"('{qname[:40]}...') od {pkt.src_ip}"),
                metric_value=float(qname_len),
                metric_threshold=float(self.qname_len_threshold),
                packet=pkt,
                tags=["exfil", "dns", "mitre:T1048"],
            )

        # Trigger 2: lot off TXT
        if txt_count >= self.txt_count_threshold:
            self._alerted_at[pkt.src_ip] = pkt.timestamp
            return AnomalyAlert(
                detector="dns_tunneling",
                severity="MEDIUM",
                src_ip=pkt.src_ip,
                dst_ip=pkt.dst_ip,
                timestamp=pkt.timestamp,
                description=(f"DNS tunneling: {txt_count} TXT upita "
                             f"od {pkt.src_ip} u {self.window_sec}s"),
                metric_value=float(txt_count),
                metric_threshold=float(self.txt_count_threshold),
                packet=pkt,
                tags=["exfil", "dns", "mitre:T1048"],
            )

        return None


# ---------------------------------------------------------------------------
# Data exfiltration detektor
# ---------------------------------------------------------------------------

class ExfiltrationDetector:
    def __init__(self, is_home_net_fn, window_sec: float = 60.0,
                 bytes_threshold: int = 10 * 1024 * 1024):
        """
        is_home_net_fn: callable(ip) -> bool, vraća True ako je IP u HOME_NET
        """
        self.is_home = is_home_net_fn
        self.window_sec = window_sec
        self.bytes_threshold = bytes_threshold
        self._windows: Dict[str, SlidingWindow] = defaultdict(
            lambda: SlidingWindow(window_sec)
        )
        self._alerted_at: Dict[str, float] = {}

    def process(self, pkt: Packet) -> Optional[AnomalyAlert]:
        if not pkt.src_ip or not pkt.dst_ip:
            return None
        # Only outbound: src u HOME_NET, dst van
        if not self.is_home(pkt.src_ip):
            return None
        if self.is_home(pkt.dst_ip):
            return None

        self._windows[pkt.src_ip].add(pkt.timestamp, pkt.size)

        last = self._alerted_at.get(pkt.src_ip)
        if last and pkt.timestamp - last < self.window_sec:
            return None

        total_bytes = sum(self._windows[pkt.src_ip].all())
        if total_bytes >= self.bytes_threshold:
            self._alerted_at[pkt.src_ip] = pkt.timestamp
            return AnomalyAlert(
                detector="data_exfiltration",
                severity="CRITICAL",
                src_ip=pkt.src_ip,
                dst_ip=pkt.dst_ip,
                timestamp=pkt.timestamp,
                description=(f"Exfiltration: {total_bytes / 1e6:.1f} MB "
                             f"poslato od {pkt.src_ip} ka {pkt.dst_ip} "
                             f"u {self.window_sec}s"),
                metric_value=float(total_bytes),
                metric_threshold=float(self.bytes_threshold),
                packet=pkt,
                tags=["exfil", "mitre:T1048"],
            )
        return None


# ---------------------------------------------------------------------------
# Beaconing detector
# ---------------------------------------------------------------------------

class BeaconingDetector:
    def __init__(self, min_samples: int = 5,
                 max_cv: float = 0.2,
                 min_gap_sec: float = 5.0,     # NEW
                 max_gap_sec: float = 300.0):
        self.min_samples = min_samples
        self.max_cv = max_cv
        self.min_gap_sec = min_gap_sec    # NEW
        self.max_gap_sec = max_gap_sec
        self._conns: Dict[Tuple[str, str], deque] = defaultdict(
            lambda: deque(maxlen=20)
        )
        self._alerted_at: Dict[Tuple[str, str], float] = {}

    def process(self, pkt: Packet) -> Optional[AnomalyAlert]:
        if pkt.ip_proto != 6 or not pkt.tcp_flags:
            return None
        if not (pkt.tcp_flags & TCP_SYN) or (pkt.tcp_flags & TCP_ACK):
            return None
        if not pkt.src_ip or not pkt.dst_ip:
            return None

        key = (pkt.src_ip, pkt.dst_ip)
        q = self._conns[key]
        q.append(pkt.timestamp)

        if len(q) < self.min_samples:
            return None

        last = self._alerted_at.get(key)
        if last and pkt.timestamp - last < 300.0:
            return None

        ts = list(q)
        iats = [ts[i+1] - ts[i] for i in range(len(ts) - 1)]
        if not iats:
            return None
        mean_iat = sum(iats) / len(iats)

        # NOVO: min_gap — C2 beacon je tipično 5s–5min
        if mean_iat < self.min_gap_sec or mean_iat > self.max_gap_sec:
            return None

        variance = sum((x - mean_iat) ** 2 for x in iats) / len(iats)
        stdev = variance ** 0.5
        cv = stdev / mean_iat

        if cv <= self.max_cv:
            self._alerted_at[key] = pkt.timestamp
            return AnomalyAlert(
                detector="beaconing",
                severity="HIGH",
                src_ip=pkt.src_ip,
                dst_ip=pkt.dst_ip,
                timestamp=pkt.timestamp,
                description=(f"Beaconing: {pkt.src_ip} -> {pkt.dst_ip}, "
                             f"{len(iats)} intervala, "
                             f"mean={mean_iat:.1f}s, CV={cv:.2f}"),
                metric_value=cv,
                metric_threshold=self.max_cv,
                packet=pkt,
                tags=["c2", "mitre:T1071"],
            )
        return None


# ---------------------------------------------------------------------------
# Generic statistical detector (EWMA + z-score)
# ---------------------------------------------------------------------------

class StatisticalDetector:
    def __init__(self, name: str, metric_fn, baseline,
                 z_threshold: float = 3.0,
                 window_sec: float = 10.0):
        self.name = name
        self.metric_fn = metric_fn
        self.baseline = baseline
        self.z_threshold = z_threshold
        self.window_sec = window_sec
        # key -> SlidingWindow(1 per paket)
        self._windows: Dict[str, SlidingWindow] = defaultdict(
            lambda: SlidingWindow(window_sec)
        )
        self._alerted_at: Dict[str, float] = {}

    def process(self, pkt: Packet) -> Optional[AnomalyAlert]:
        result = self.metric_fn(pkt)
        if result is None:
            return None
        key, value = result
        if key is None:
            return None

        # Update window
        self._windows[key].add(pkt.timestamp, value)

        # Current "rate" = count in window
        current_rate = self._windows[key].count()

        z = self.baseline.z_score(key, current_rate)
        self.baseline.update(key, current_rate)

        if z is None:
            return None  # warmup

        last = self._alerted_at.get(key)
        if last and pkt.timestamp - last < self.window_sec:
            return None

        if abs(z) >= self.z_threshold:
            self._alerted_at[key] = pkt.timestamp
            severity = "HIGH" if abs(z) >= 5.0 else "MEDIUM"
            return AnomalyAlert(
                detector=f"statistical_{self.name}",
                severity=severity,
                src_ip=key if isinstance(key, str) else None,
                dst_ip=pkt.dst_ip,
                timestamp=pkt.timestamp,
                description=(f"Statistic anomaly ({self.name}): "
                             f"key={key}, rate={current_rate}, "
                             f"z={z:.2f} (threshold={self.z_threshold})"),
                metric_value=z,
                metric_threshold=self.z_threshold,
                packet=pkt,
                tags=["statistical", self.name],
            )
        return None