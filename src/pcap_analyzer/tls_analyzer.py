"""TLS traffic analysis -- SNI extraction, version detection, certificate indicators."""

from __future__ import annotations

from collections import Counter

from pcap_analyzer.models import Packet, Protocol, TLSHandshake

# TLS version mapping
TLS_VERSIONS: dict[str, str] = {
    "1.0": "TLS 1.0",
    "1.1": "TLS 1.1",
    "1.2": "TLS 1.2",
    "1.3": "TLS 1.3",
    "3.0": "SSL 3.0",
}

# TLS versions considered outdated or insecure
INSECURE_TLS_VERSIONS: set[str] = {"3.0", "1.0", "1.1"}


def extract_tls_handshakes(
    packets: list[Packet],
    raw_tls: list[dict[str, object]] | None = None,
) -> list[TLSHandshake]:
    """Extract TLS handshakes from packets and/or raw JSON data."""
    handshakes: list[TLSHandshake] = []

    if raw_tls:
        for record in raw_tls:
            handshakes.append(TLSHandshake(
                timestamp=float(record.get("timestamp", 0.0)),  # type: ignore[arg-type]
                src_ip=str(record.get("src_ip", "")),
                dst_ip=str(record.get("dst_ip", "")),
                sni=str(record.get("sni", "")),
                tls_version=str(record.get("tls_version", "1.2")),
                cipher_suites=list(record.get("cipher_suites", [])),  # type: ignore[arg-type]
                is_self_signed=bool(record.get("is_self_signed", False)),
            ))
        return handshakes

    # Heuristic extraction from TCP port 443 Client Hello
    for pkt in packets:
        if pkt.protocol != Protocol.TCP or pkt.dst_port != 443:
            continue
        if not pkt.payload or len(pkt.payload) < 6:
            continue

        sni = _extract_sni_from_client_hello(pkt.payload)
        if sni:
            handshakes.append(TLSHandshake(
                timestamp=pkt.timestamp,
                src_ip=pkt.src_ip,
                dst_ip=pkt.dst_ip,
                sni=sni,
            ))

    return handshakes


def _extract_sni_from_client_hello(payload: bytes) -> str:
    """Attempt to extract SNI from a TLS Client Hello message.

    This is a simplified parser that looks for the SNI extension
    in the Client Hello handshake message.
    """
    # TLS record: content_type(1) + version(2) + length(2)
    if len(payload) < 5:
        return ""

    content_type = payload[0]
    if content_type != 0x16:  # Handshake
        return ""

    # Handshake message: type(1) + length(3) + ...
    if len(payload) < 6:
        return ""

    handshake_type = payload[5]
    if handshake_type != 0x01:  # Client Hello
        return ""

    # Search for SNI extension (type 0x0000)
    # This is a simplified search through the payload
    idx = 0
    while idx < len(payload) - 5:
        if payload[idx] == 0x00 and payload[idx + 1] == 0x00:
            # Potential SNI extension
            if idx + 4 < len(payload):
                sni_list_len = int.from_bytes(payload[idx + 2:idx + 4], "big")
                if 0 < sni_list_len < 256 and idx + 4 + sni_list_len <= len(payload):
                    # Try to extract server name
                    name_start = idx + 7  # Skip type(1) + name_length(2)
                    if name_start < len(payload):
                        name_len = int.from_bytes(
                            payload[idx + 5:idx + 7], "big"
                        ) if idx + 7 <= len(payload) else 0
                        if 0 < name_len < 256:
                            end = name_start + name_len
                            if end <= len(payload):
                                try:
                                    name = payload[name_start:end].decode("ascii")
                                    if "." in name and all(
                                        c.isalnum() or c in ".-"
                                        for c in name
                                    ):
                                        return name
                                except (UnicodeDecodeError, ValueError):
                                    pass
        idx += 1

    return ""


def find_insecure_tls_versions(
    handshakes: list[TLSHandshake],
) -> list[TLSHandshake]:
    """Find handshakes using insecure TLS versions."""
    return [h for h in handshakes if h.tls_version in INSECURE_TLS_VERSIONS]


def find_self_signed_certs(
    handshakes: list[TLSHandshake],
) -> list[TLSHandshake]:
    """Find handshakes indicating self-signed certificates."""
    return [h for h in handshakes if h.is_self_signed]


def sni_distribution(handshakes: list[TLSHandshake]) -> dict[str, int]:
    """Count connections per SNI value."""
    return dict(Counter(h.sni for h in handshakes).most_common())


def tls_version_distribution(handshakes: list[TLSHandshake]) -> dict[str, int]:
    """Count connections per TLS version."""
    return dict(Counter(h.tls_version for h in handshakes).most_common())


def detect_sni_ip_mismatch(
    handshakes: list[TLSHandshake],
    known_domains: dict[str, set[str]] | None = None,
) -> list[TLSHandshake]:
    """Find handshakes where SNI doesn't match expected IPs.

    If known_domains mapping is not provided, this checks for
    connections to RFC 5737 test ranges that use production-looking SNIs.
    """
    mismatches: list[TLSHandshake] = []

    if known_domains:
        for h in handshakes:
            expected_ips = known_domains.get(h.sni, set())
            if expected_ips and h.dst_ip not in expected_ips:
                mismatches.append(h)
    else:
        # Flag suspicious patterns -- connections to unusual IPs with common SNIs
        for h in handshakes:
            if h.sni and h.dst_ip.startswith("203.0.113."):
                # Test range IPs with real-looking SNIs could indicate C2
                if not h.sni.endswith(".test"):
                    mismatches.append(h)

    return mismatches


def analyze_tls(
    packets: list[Packet],
    raw_tls: list[dict[str, object]] | None = None,
) -> dict[str, object]:
    """Run full TLS analysis and return results dict."""
    handshakes = extract_tls_handshakes(packets, raw_tls)

    return {
        "handshakes": handshakes,
        "total_handshakes": len(handshakes),
        "sni_distribution": sni_distribution(handshakes),
        "tls_version_distribution": tls_version_distribution(handshakes),
        "insecure_versions": find_insecure_tls_versions(handshakes),
        "self_signed": find_self_signed_certs(handshakes),
        "sni_ip_mismatches": detect_sni_ip_mismatch(handshakes),
    }
