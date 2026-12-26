
from typing import Dict, Any, Optional
from siem.event import Event


_MOCK_GEOIP = {
    "8.8.8.8": {"country": "US", "city": "Mountain View", "asn": "AS15169 Google"},
    "1.1.1.1": {"country": "US", "city": "San Francisco", "asn": "AS13335 Cloudflare"},
    "185.220.101.5": {"country": "DE", "city": "Frankfurt", "asn": "AS205100 F3 Netze"},
    "6.6.6.6": {"country": "US", "city": "Fort Huachuca", "asn": "AS749 DoD"},
}

# Mock threat intel — poznati C2 / malware IP-jevi
_MOCK_THREAT_INTEL = {
    "185.220.101.5": {"threat": "known_tor_exit", "confidence": 0.9},
    "6.6.6.6": {"threat": "c2_beacon", "confidence": 0.85},
}


def geoip_lookup(ip: str) -> Optional[Dict[str, Any]]:
    return _MOCK_GEOIP.get(ip)


def threat_intel_lookup(ip: str) -> Optional[Dict[str, Any]]:
    return _MOCK_THREAT_INTEL.get(ip)


def enrich_event(event: Event) -> Event:
    if event.network and event.network.src_ip:
        geo = geoip_lookup(event.network.src_ip)
        if geo:
            event.metadata.setdefault("geoip", {})["src"] = geo

    if event.network and event.network.dst_ip:
        geo = geoip_lookup(event.network.dst_ip)
        if geo:
            event.metadata.setdefault("geoip", {})["dst"] = geo
        ti = threat_intel_lookup(event.network.dst_ip)
        if ti:
            event.metadata["threat_intel"] = ti
            # Threat intel match = boost severity
            if ti.get("confidence", 0) >= 0.8:
                event.metadata["severity_boosted"] = True

    return event