"""
AnomalyDetector — aggregates all detectors and provides a single entry point.

Usage example:
detector = AnomalyDetector(is_home_net_fn=lambda ip: ...)
for pkt in capture(...):
    alerts = detector.process(pkt)
    for alert in alerts:
        print(alert)
"""
from typing import List, Callable, Optional
from core.packet import Packet
from anomaly.detectors import (
    AnomalyAlert,
    PortScanDetector,
    SynFloodDetector,
    DnsTunnelingDetector,
    ExfiltrationDetector,
    BeaconingDetector,
    StatisticalDetector,
)
from anomaly.baseline import Baseline


class AnomalyDetector:
    def __init__(self, is_home_net_fn: Callable[[str], bool],
                 enable_statistical: bool = True):
        self.is_home_net = is_home_net_fn

        # Specific detectors
        self.port_scan = PortScanDetector()
        self.syn_flood = SynFloodDetector()
        self.dns_tunneling = DnsTunnelingDetector()
        self.exfiltration = ExfiltrationDetector(is_home_net_fn)
        self.beaconing = BeaconingDetector()

        # Generic statistic detector
        self.statistical: List[StatisticalDetector] = []
        if enable_statistical:
            # Metric 1: number of packets per src IP (in window)
            self.statistical.append(StatisticalDetector(
                name="packet_rate",
                metric_fn=lambda pkt: (pkt.src_ip, 1) if pkt.src_ip else None,
                baseline=Baseline(alpha=0.2, min_samples=30),
                z_threshold=3.5,
                window_sec=10.0,
            ))
            # Metric 2: number of new dst ports per src IP
            self.statistical.append(StatisticalDetector(
                name="dst_port_count",
                metric_fn=lambda pkt: (
                    (pkt.src_ip, pkt.dst_port) if pkt.src_ip and pkt.dst_port else None
                ),
                baseline=Baseline(alpha=0.2, min_samples=30),
                z_threshold=3.5,
                window_sec=30.0,
            ))

    def process(self, pkt: Packet) -> List[AnomalyAlert]:
        alerts: List[AnomalyAlert] = []
        for det in [self.port_scan, self.syn_flood, self.dns_tunneling,
                    self.exfiltration, self.beaconing]:
            a = det.process(pkt)
            if a:
                alerts.append(a)
        for det in self.statistical:
            a = det.process(pkt)
            if a:
                alerts.append(a)
        return alerts