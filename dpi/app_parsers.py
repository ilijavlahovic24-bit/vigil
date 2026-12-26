"""
L7 parsers: HTTP, DNS, TLS ClientHello (SNI).

Each parser receives raw bytes (payload above L4) and returns a dict
with fields extracted, or None if the payload is not of that protocol.

"""

import struct
from typing import Optional, Dict, Any

# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

HTTP_METHODS = (
    b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ",
    b"OPTIONS ", b"PATCH ", b"TRACE ", b"CONNECT ",
)


def parse_http(payload: bytes) -> Optional[Dict[str, Any]]:

    if not payload:
        return None

    if not payload.startswith(HTTP_METHODS):
        return None

    text = payload.decode("latin-1")

    # Request line until first \r\n
    if "\r\n" not in text:
        return None

    head, _, _rest = text.partition("\r\n\r\n")  # body
    lines = head.split("\r\n")
    if not lines:
        return None

    parts = lines[0].split(" ")
    if len(parts) < 3:
        return None
    method, uri, version = parts[0], parts[1], parts[2]
    if not version.startswith("HTTP/"):
        return None

    # Headers
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if not line:
            break
        if ":" in line:
            name, _, value = line.partition(":")
            headers[name.strip().lower()] = value.strip()

    return {
        "method": method,
        "uri": uri,
        "version": version,
        "headers": headers,
        "host": headers.get("host", ""),
        "user_agent": headers.get("user-agent", ""),
    }


# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------

DNS_TYPES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR",
    15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 255: "ANY",
}


def parse_dns(payload: bytes) -> Optional[Dict[str, Any]]:
    if len(payload) < 12:
        return None

    txid, flags, qdcount, ancount, nscount, arcount = struct.unpack(
        "!HHHHHH", payload[:12]
    )
    is_response = bool((flags >> 15) & 1)
    if qdcount < 1:
        return None

    offset = 12
    labels = []
    while offset < len(payload):
        length = payload[offset]
        if length == 0:
            offset += 1
            break
        # 0xC0 mask = pointer compression (in the response); it is not present in the query,
        # but we stop here to avoid reading garbage
        if length & 0xC0:
            break
        label_start = offset + 1
        label_end = label_start + length
        if label_end > len(payload):
            return None
        labels.append(payload[label_start:label_end].decode("ascii", errors="replace"))
        offset = label_end

    qname = ".".join(labels)

    if offset + 4 > len(payload):
        return None
    qtype, qclass = struct.unpack("!HH", payload[offset:offset + 4])

    return {
        "txid": txid,
        "is_response": is_response,
        "qname": qname,
        "qtype": qtype,
        "qtype_name": DNS_TYPES.get(qtype, str(qtype)),
        "qclass": qclass,
        "qname_len": len(qname),
    }


# ---------------------------------------------------------------------------
# TLS (ClientHello / SNI)
# ---------------------------------------------------------------------------

def parse_tls_client_hello(payload: bytes) -> Optional[Dict[str, Any]]:
    if len(payload) < 6:
        return None

    # TLS record header
    content_type = payload[0]
    if content_type != 0x16:  # 0x16 = Handshake
        return None
    if payload[1] != 0x03:  # major version mora biti 3 (SSL 3.0+)
        return None

    record_len = struct.unpack("!H", payload[3:5])[0]
    if len(payload) < 5 + record_len:
        return None

    handshake = payload[5:5 + record_len]
    if len(handshake) < 4:
        return None

    hs_type = handshake[0]
    if hs_type != 0x01:  # ClientHello
        return None

    hs_len = int.from_bytes(handshake[1:4], "big")
    body = handshake[4:4 + hs_len]
    if len(body) < 34:  # version(2) + random(32)
        return None

    offset = 34

    # Session ID
    if offset >= len(body):
        return None
    sid_len = body[offset]
    offset += 1 + sid_len

    # Cipher suites
    if offset + 2 > len(body):
        return None
    cs_len = struct.unpack("!H", body[offset:offset + 2])[0]
    offset += 2 + cs_len

    # Compression methods
    if offset >= len(body):
        return None
    cm_len = body[offset]
    offset += 1 + cm_len

    sni = None
    # Extensions
    if offset + 2 <= len(body):
        ext_total_len = struct.unpack("!H", body[offset:offset + 2])[0]
        offset += 2
        ext_end = offset + ext_total_len

        while offset + 4 <= ext_end and offset + 4 <= len(body):
            ext_type, ext_len = struct.unpack("!HH", body[offset:offset + 4])
            offset += 4
            ext_data = body[offset:offset + ext_len]
            offset += ext_len

            if ext_type == 0x0000:  # SNI
                # ServerNameList
                if len(ext_data) < 2:
                    continue
                _list_len = struct.unpack("!H", ext_data[0:2])[0]
                p = 2
                while p + 3 <= len(ext_data):
                    name_type = ext_data[p]
                    name_len = struct.unpack("!H", ext_data[p + 1:p + 3])[0]
                    p += 3
                    if name_type == 0 and p + name_len <= len(ext_data):
                        sni = ext_data[p:p + name_len].decode("ascii", errors="replace")
                    p += name_len
                break

    return {
        "version": f"{payload[1]}.{payload[2]}",
        "sni": sni,
    }


# ---------------------------------------------------------------------------
# Protocol detection + dispatcher
# ---------------------------------------------------------------------------

def detect_app_proto(payload: bytes, ip_proto: int, sport: int, dport: int) -> Optional[str]:
    """
    Heuristically determines the application protocol.
    Combines port hint + payload signature.
    """
    if not payload:
        return None

    # --- TLS: record type 0x16 + version major 0x03 ---
    if len(payload) >= 3 and payload[0] == 0x16 and payload[1] == 0x03:
        return "TLS"

    # --- HTTP: start ---
    if payload.startswith(HTTP_METHODS):
        return "HTTP"

    # --- DNS: UDP 53 or TCP 53 ---
    if dport == 53 or sport == 53:
        if ip_proto == 17:  # UDP
            return "DNS"
        # TCP DNS has 2B length prefix
        if ip_proto == 6 and len(payload) >= 2:
            return "DNS"

    # --- SSH ---
    if payload.startswith(b"SSH-"):
        return "SSH"

    return None


def enrich_packet(pkt) -> None:
    """
    Entry point: populates pkt.app_proto and pkt.app_data.
    It is called from the main pipeline after L4 parsing.
    """
    proto = detect_app_proto(pkt.payload, pkt.ip_proto, pkt.src_port or 0, pkt.dst_port or 0)
    if proto is None:
        return

    pkt.app_proto = proto

    if proto == "HTTP":
        data = parse_http(pkt.payload)
        if data:
            pkt.app_data.update(data)
    elif proto == "DNS":
        payload = pkt.payload
        # TCP DNS: the first 2 bytes are the length of the message
        if pkt.ip_proto == 6 and len(payload) >= 2:
            payload = payload[2:]
        data = parse_dns(payload)
        if data:
            pkt.app_data.update(data)
    elif proto == "TLS":
        data = parse_tls_client_hello(pkt.payload)
        if data:
            pkt.app_data.update(data)