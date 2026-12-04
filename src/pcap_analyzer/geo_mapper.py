"""Synthetic GeoIP mapping for IP addresses.

Uses embedded data for demo purposes -- no external API or database required.
All IP ranges use RFC 5737 (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
and documentation ranges.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Optional


@dataclass
class GeoLocation:
    ip: str
    country_code: str
    country_name: str
    city: str
    latitude: float
    longitude: float
    asn: str = ""
    org: str = ""


KNOWN_RANGES: dict[str, dict] = {
    "192.0.2.": {
        "country_code": "US", "country_name": "United States",
        "city": "San Francisco", "lat": 37.77, "lon": -122.42,
        "asn": "AS64496", "org": "Example Corp",
    },
    "198.51.100.": {
        "country_code": "DE", "country_name": "Germany",
        "city": "Frankfurt", "lat": 50.11, "lon": 8.68,
        "asn": "AS64497", "org": "Test Networks GmbH",
    },
    "203.0.113.": {
        "country_code": "SG", "country_name": "Singapore",
        "city": "Singapore", "lat": 1.35, "lon": 103.82,
        "asn": "AS64498", "org": "Documentation Net Pte",
    },
    "10.0.": {
        "country_code": "XX", "country_name": "Private (RFC 1918)",
        "city": "Internal", "lat": 0, "lon": 0,
        "asn": "AS0", "org": "Private Network",
    },
    "172.16.": {
        "country_code": "XX", "country_name": "Private (RFC 1918)",
        "city": "Internal", "lat": 0, "lon": 0,
        "asn": "AS0", "org": "Private Network",
    },
    "192.168.": {
        "country_code": "XX", "country_name": "Private (RFC 1918)",
        "city": "Internal", "lat": 0, "lon": 0,
        "asn": "AS0", "org": "Private Network",
    },
}

FALLBACK_COUNTRIES = [
    ("GB", "United Kingdom", "London", 51.51, -0.13, "AS64500", "Demo ISP Ltd"),
    ("JP", "Japan", "Tokyo", 35.68, 139.69, "AS64501", "Example Telecom KK"),
    ("AU", "Australia", "Sydney", -33.87, 151.21, "AS64502", "Test Broadband Pty"),
    ("BR", "Brazil", "Sao Paulo", -23.55, -46.63, "AS64503", "Demo Telecom SA"),
    ("NL", "Netherlands", "Amsterdam", 52.37, 4.90, "AS64504", "Example Hosting BV"),
    ("IN", "India", "Mumbai", 19.08, 72.88, "AS64505", "Test Networks Pvt"),
    ("CA", "Canada", "Toronto", 43.65, -79.38, "AS64506", "Demo Net Inc"),
    ("AE", "United Arab Emirates", "Dubai", 25.20, 55.27, "AS64507", "Example Telecom LLC"),
]


def _hash_ip(ip: str) -> int:
    return int(hashlib.md5(ip.encode()).hexdigest()[:8], 16)


def lookup_ip(ip: str) -> GeoLocation:
    for prefix, info in KNOWN_RANGES.items():
        if ip.startswith(prefix):
            return GeoLocation(
                ip=ip,
                country_code=info["country_code"],
                country_name=info["country_name"],
                city=info["city"],
                latitude=info["lat"],
                longitude=info["lon"],
                asn=info["asn"],
                org=info["org"],
            )

    idx = _hash_ip(ip) % len(FALLBACK_COUNTRIES)
    cc, cn, city, lat, lon, asn, org = FALLBACK_COUNTRIES[idx]
    return GeoLocation(
        ip=ip, country_code=cc, country_name=cn,
        city=city, latitude=lat, longitude=lon,
        asn=asn, org=org,
    )


def lookup_many(ips: list[str]) -> dict[str, GeoLocation]:
    return {ip: lookup_ip(ip) for ip in ips}


def country_summary(geos: dict[str, GeoLocation]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for geo in geos.values():
        key = f"{geo.country_code} ({geo.country_name})"
        counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items(), key=lambda x: -x[1]))
