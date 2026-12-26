# tests/test_signatures.py
import struct
from core.packet import Packet
from signatures.rules import parse_rule, NetworkMatcher, PortMatcher, ContentCondition
from signatures.engine import SignatureEngine
from signatures.aho_corasick import AhoCorasick


# --- Helpers ---

def make_packet(payload=b"", app_proto=None, app_data=None, ip_proto=6,
                src_ip="10.0.0.1", dst_ip="8.8.8.8",
                src_port=40000, dst_port=80):
    p = Packet(timestamp=0.0)
    p.src_ip = src_ip
    p.dst_ip = dst_ip
    p.ip_proto = ip_proto
    p.src_port = src_port
    p.dst_port = dst_port
    p.payload = payload
    p.app_proto = app_proto
    p.app_data = app_data or {}
    return p


# --- NetworkMatcher ---

def test_network_matcher_cidr():
    m = NetworkMatcher("192.168.1.0/24")
    assert m.match("192.168.1.5")
    assert not m.match("10.0.0.1")

def test_network_matcher_negate():
    m = NetworkMatcher("!192.168.1.0/24")
    assert not m.match("192.168.1.5")
    assert m.match("10.0.0.1")

def test_network_matcher_any():
    m = NetworkMatcher("any")
    assert m.match("1.2.3.4")


# --- PortMatcher ---

def test_port_matcher_single():
    m = PortMatcher("80")
    assert m.match(80)
    assert not m.match(81)

def test_port_matcher_range():
    m = PortMatcher("1024:65535")
    assert m.match(8080)
    assert not m.match(80)

def test_port_matcher_list():
    m = PortMatcher("80,443,8080")
    assert m.match(443)
    assert not m.match(22)


# --- Rule parser ---

def test_parse_simple_rule():
    line = 'alert tcp any any -> any 80 (msg:"Test"; content:"foo"; sid:1; rev:1;)'
    r = parse_rule(line)
    assert r.action == "alert"
    assert r.protocol == "tcp"
    assert r.msg == "Test"
    assert r.sid == 1
    assert len(r.contents) == 1
    assert r.contents[0].pattern == b"foo"
    assert r.contents[0].buffer == "payload"

def test_parse_rule_with_http_uri():
    line = 'alert tcp any any -> any 80 (http_uri; content:"/admin"; sid:2;)'
    r = parse_rule(line)
    assert r.contents[0].buffer == "http_uri"

def test_parse_rule_multiple_content():
    line = 'alert tcp any any -> any 80 (content:"foo"; content:"bar"; sid:3;)'
    r = parse_rule(line)
    assert len(r.contents) == 2
    assert r.contents[0].pattern == b"foo"
    assert r.contents[1].pattern == b"bar"

def test_parse_rule_nocase_depth_offset():
    line = 'alert tcp any any -> any 80 (content:"FOO"; nocase; depth:100; offset:5; sid:4;)'
    r = parse_rule(line)
    c = r.contents[0]
    assert c.nocase is True
    assert c.depth == 100
    assert c.offset == 5

def test_parse_rule_hex_escape():
    line = 'alert tcp any any -> any any (content:"|de ad be ef|"; sid:5;)'
    r = parse_rule(line)
    assert r.contents[0].pattern == b"\xde\xad\xbe\xef"

def test_parse_rule_variables():
    line = 'alert tcp $HOME_NET any -> $EXT 80 (content:"x"; sid:6;)'
    r = parse_rule(line, variables={"$HOME_NET": "10.0.0.0/24", "$EXT": "any"})
    assert r.src_net.match("10.0.0.5")
    assert not r.src_net.match("8.8.8.8")

def test_parse_rule_pcre():
    line = 'alert tcp any any -> any 80 (pcre:"/GET\\s+/i"; sid:7;)'
    r = parse_rule(line)
    assert len(r.pcres) == 1


# --- Rule matching ---

def test_rule_match_payload_content():
    line = 'alert tcp any any -> any 80 (content:"attack"; sid:1;)'
    r = parse_rule(line)
    assert r.match(make_packet(payload=b"this is an attack"))
    assert not r.match(make_packet(payload=b"benign"))

def test_rule_match_http_uri():
    line = 'alert tcp any any -> any 80 (http_uri; content:"/admin"; sid:1;)'
    r = parse_rule(line)
    pkt = make_packet(
        payload=b"GET /admin HTTP/1.1\r\n\r\n",
        app_proto="HTTP",
        app_data={"uri": "/admin", "headers": {}},
    )
    assert r.match(pkt)

def test_rule_match_dns_query():
    line = 'alert udp any any -> any 53 (dns_query; content:".onion"; sid:1;)'
    r = parse_rule(line)
    pkt = make_packet(
        payload=b"\x00" * 12,
        app_proto="DNS",
        app_data={"qname": "abc.onion"},
        ip_proto=17, dst_port=53,
    )
    assert r.match(pkt)

def test_rule_match_tls_sni():
    line = 'alert tcp any any -> any 443 (tls_sni; content:"evil.com"; sid:1;)'
    r = parse_rule(line)
    pkt = make_packet(
        payload=b"\x16\x03\x01",
        app_proto="TLS",
        app_data={"sni": "evil.com"},
        dst_port=443,
    )
    assert r.match(pkt)

def test_rule_negated_src_net():
    line = 'alert tcp !$HOME_NET any -> $HOME_NET any (content:"x"; sid:1;)'
    r = parse_rule(line, {"$HOME_NET": "10.0.0.0/24"})
    pkt = make_packet(src_ip="8.8.8.8", dst_ip="10.0.0.5", payload=b"x")
    assert r.match(pkt)
    pkt2 = make_packet(src_ip="10.0.0.5", dst_ip="10.0.0.5", payload=b"x")
    assert not r.match(pkt2)


# --- Aho-Corasick ---

def test_ac_single_pattern():
    ac = AhoCorasick()
    ac.add(b"foo", "r1")
    ac.build()
    assert list(ac.search(b"hello foo world")) == ["r1"]

def test_ac_multiple_patterns():
    ac = AhoCorasick()
    ac.add(b"he", "r1")
    ac.add(b"she", "r2")
    ac.add(b"his", "r3")
    ac.add(b"hers", "r4")
    ac.build()
    text = b"ushers"
    found = set(ac.search(text))
    assert "r2" in found  # she
    assert "r4" in found  # hers

def test_ac_no_match():
    ac = AhoCorasick()
    ac.add(b"foo", "r1")
    ac.build()
    assert list(ac.search(b"bar")) == []


# --- SignatureEngine ---

def test_engine_basic():
    rule = parse_rule('alert tcp any any -> any 80 (content:"attack"; sid:1;)')
    engine = SignatureEngine([rule], use_fast_pattern=False)
    dets = engine.match_packet(make_packet(payload=b"attack here"))
    assert len(dets) == 1
    assert dets[0].rule_sid == 1

def test_engine_fast_pattern():
    rules = [
        parse_rule('alert tcp any any -> any 80 (content:"attack"; sid:1;)'),
        parse_rule('alert tcp any any -> any 80 (content:"malware"; sid:2;)'),
    ]
    engine = SignatureEngine(rules, use_fast_pattern=True)
    dets = engine.match_packet(make_packet(payload=b"this is malware"))
    assert len(dets) == 1
    assert dets[0].rule_sid == 2

def test_engine_multiple_matches():
    rules = [
        parse_rule('alert tcp any any -> any any (content:"foo"; sid:1;)'),
        parse_rule('alert tcp any any -> any any (content:"bar"; sid:2;)'),
    ]
    engine = SignatureEngine(rules, use_fast_pattern=True)
    dets = engine.match_packet(make_packet(payload=b"foo and bar"))
    assert len(dets) == 2
    assert {d.rule_sid for d in dets} == {1, 2}