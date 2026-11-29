"""Tests for TLS analysis module."""

from pcap_analyzer.tls_analyzer import (
    analyze_tls,
    detect_sni_ip_mismatch,
    extract_tls_handshakes,
    find_insecure_tls_versions,
    find_self_signed_certs,
    sni_distribution,
    tls_version_distribution,
)
from pcap_analyzer.models import TLSHandshake


def test_extract_tls_handshakes_from_raw():
    """Test extracting TLS handshakes from raw JSON data."""
    raw = [
        {
            "timestamp": 1700000000.0,
            "src_ip": "192.0.2.10",
            "dst_ip": "198.51.100.10",
            "sni": "www.example.test",
            "tls_version": "1.3",
            "is_self_signed": False,
        },
    ]
    handshakes = extract_tls_handshakes([], raw)
    assert len(handshakes) == 1
    assert handshakes[0].sni == "www.example.test"


def test_find_insecure_tls_versions(sample_tls_handshakes):
    """Test finding handshakes with insecure TLS versions."""
    insecure = find_insecure_tls_versions(sample_tls_handshakes)
    assert len(insecure) == 1
    assert insecure[0].tls_version == "1.0"


def test_find_self_signed_certs(sample_tls_handshakes):
    """Test finding self-signed certificate indicators."""
    self_signed = find_self_signed_certs(sample_tls_handshakes)
    assert len(self_signed) == 1
    assert self_signed[0].sni == "c2.malware.test"


def test_sni_distribution(sample_tls_handshakes):
    """Test SNI distribution counting."""
    dist = sni_distribution(sample_tls_handshakes)
    assert len(dist) == 3
    assert "www.example.test" in dist


def test_tls_version_distribution(sample_tls_handshakes):
    """Test TLS version distribution counting."""
    dist = tls_version_distribution(sample_tls_handshakes)
    assert "1.3" in dist
    assert "1.2" in dist
    assert "1.0" in dist


def test_detect_sni_ip_mismatch(sample_tls_handshakes):
    """Test detecting SNI/IP mismatches."""
    # With known domains mapping
    known = {"www.example.test": {"198.51.100.10"}}
    mismatches = detect_sni_ip_mismatch(sample_tls_handshakes, known)
    # c2.malware.test to 203.0.113.50 should not mismatch (not in known)
    # cdn.example.test to 198.51.100.20 should not mismatch (not in known)
    assert isinstance(mismatches, list)


def test_analyze_tls_full(sample_tls_handshakes):
    """Test full TLS analysis pipeline."""
    raw = [
        {
            "timestamp": h.timestamp,
            "src_ip": h.src_ip,
            "dst_ip": h.dst_ip,
            "sni": h.sni,
            "tls_version": h.tls_version,
            "is_self_signed": h.is_self_signed,
        }
        for h in sample_tls_handshakes
    ]
    results = analyze_tls([], raw)
    assert results["total_handshakes"] == 3
    assert len(results["insecure_versions"]) == 1
    assert len(results["self_signed"]) == 1
