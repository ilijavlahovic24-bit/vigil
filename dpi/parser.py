"""
L2-L4 parsing: Ethernet -> IPv4 -> TCP/UDP.

Pure Python — runs identically on Windows and Linux.
"""
import socket
import struct
import time

from core.packet import Packet
from dpi.app_parsers import enrich_packet

# EtherType consts
ETH_P_IP = 0x0800
ETH_P_IPV6 = 0x86DD
ETH_P_ARP = 0x0806

# IP protocol
IPPROTO_TCP = 6
IPPROTO_UDP = 17
IPPROTO_ICMP = 1


def _mac(raw: bytes) -> str:
    """6 bytes -> 'aa:bb:cc:dd:ee:ff'"""
    return ":".join(f"{b:02x}" for b in raw)


def parse_ethernet(frame: bytes):
    """Returns (src_mac, dst_mac, ethertype, payload_bytes)."""
    if len(frame) < 14:
        raise ValueError("Frame to short for Ethernet header")
    dst_mac = _mac(frame[0:6])
    src_mac = _mac(frame[6:12])
    ethertype = struct.unpack("!H", frame[12:14])[0]
    return src_mac, dst_mac, ethertype, frame[14:]


def parse_ipv4(data: bytes):
    if len(data) < 20:
        raise ValueError("Short for IPv4 header")
    ver_ihl = data[0]
    version = ver_ihl >> 4
    ihl = (ver_ihl & 0x0F) * 4
    if version != 4:
        raise ValueError(f"Not IPv4: version={version}")

    total_len = struct.unpack("!H", data[2:4])[0]
    ttl = data[8]
    proto = data[9]
    src_ip = socket.inet_ntoa(data[12:16])
    dst_ip = socket.inet_ntoa(data[16:20])

    payload = data[ihl:total_len]
    return {
        "src_ip": src_ip, "dst_ip": dst_ip,
        "ip_proto": proto, "ttl": ttl, "ip_len": total_len,
        "payload": payload,
    }


def parse_tcp(data: bytes):
    if len(data) < 20:
        raise ValueError("Short for TCP header")
    src_port, dst_port, seq, ack = struct.unpack("!HHII", data[0:12])
    data_offset = (data[12] >> 4) * 4
    flags = data[13]
    payload = data[data_offset:]
    return {
        "src_port": src_port, "dst_port": dst_port,
        "tcp_seq": seq, "tcp_ack": ack,
        "tcp_flags": flags, "payload": payload,
    }


def parse_udp(data: bytes):
    if len(data) < 8:
        raise ValueError("Short for  UDP header")
    src_port, dst_port, length, _ = struct.unpack("!HHHH", data[0:8])
    payload = data[8:length]
    return {
        "src_port": src_port, "dst_port": dst_port, "payload": payload,
    }


def parse_frame(frame: bytes) -> Packet:
    """
    Input: raw Ethernet frame.
    Output: filled Packet (L2+L3+L4).
    """
    pkt = Packet(timestamp=time.time())
    src_mac, dst_mac, ethertype, eth_payload = parse_ethernet(frame)
    pkt.src_mac, pkt.dst_mac, pkt.ethertype = src_mac, dst_mac, ethertype

    if ethertype == ETH_P_IP:
        ip = parse_ipv4(eth_payload)
        pkt.src_ip = ip["src_ip"]; pkt.dst_ip = ip["dst_ip"]
        pkt.ip_proto = ip["ip_proto"]; pkt.ttl = ip["ttl"]
        pkt.ip_len = ip["ip_len"]
        l4 = ip["payload"]

        if pkt.ip_proto == IPPROTO_TCP:
            tcp = parse_tcp(l4)
            pkt.src_port = tcp["src_port"]; pkt.dst_port = tcp["dst_port"]
            pkt.tcp_seq = tcp["tcp_seq"]; pkt.tcp_ack = tcp["tcp_ack"]
            pkt.tcp_flags = tcp["tcp_flags"]
            pkt.payload = tcp["payload"]
        elif pkt.ip_proto == IPPROTO_UDP:
            udp = parse_udp(l4)
            pkt.src_port = udp["src_port"]; pkt.dst_port = udp["dst_port"]
            pkt.payload = udp["payload"]
        else:
            pkt.payload = l4
    enrich_packet(pkt)  # app_proto and app_data
    return pkt