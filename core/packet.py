# core/packet.py
from dataclasses import dataclass, field
from typing import Optional, Dict, Any


@dataclass
class Packet:
    """
    A normalized packet traveling through a pipeline.
    Raw bytes are parsed once, here, and still all modules
    work with this object (do not reparse).
    """
    timestamp: float
    src_mac: str = ""
    dst_mac: str = ""
    ethertype: int = 0

    # L3
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    ip_proto: Optional[int] = None      # 6=TCP, 17=UDP, 1=ICMP
    ttl: Optional[int] = None
    ip_len: Optional[int] = None

    # L4
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    tcp_flags: Optional[int] = None
    tcp_seq: Optional[int] = None
    tcp_ack: Optional[int] = None

    # L7
    payload: bytes = b""
    app_proto: Optional[str] = None
    app_data: Dict[str, Any] = field(default_factory=dict)

    @property
    def size(self) -> int:
        return self.ip_len or len(self.payload)

    def five_tuple(self) -> tuple:
        return (self.src_ip, self.dst_ip, self.src_port, self.dst_port, self.ip_proto)

    def __repr__(self) -> str:
        return (f"Packet({self.src_ip}:{self.src_port} -> "
                f"{self.dst_ip}:{self.dst_port} proto={self.ip_proto} "
                f"len={self.size})")