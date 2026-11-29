"""Tests for synthetic data generation."""

import json
from pathlib import Path

from pcap_analyzer.sample_data import (
    generate_beacon_traffic,
    generate_dns_tunneling,
    generate_large_transfer,
    generate_normal_browsing,
    generate_synthetic_capture,
    save_synthetic_capture,
)


def test_generate_normal_browsing():
    """Test normal browsing traffic generation."""
    data = generate_normal_browsing(1700000000.0, count=50)
    assert len(data["packets"]) > 0
    assert len(data["dns_queries"]) > 0
    # Check IPs are in test ranges
    for pkt in data["packets"]:
        assert (
            pkt["src_ip"].startswith("192.0.2.")
            or pkt["dst_ip"].startswith("192.0.2.")
        )


def test_generate_beacon_traffic():
    """Test beacon traffic generation."""
    data = generate_beacon_traffic(
        1700000000.0, interval=60.0, jitter=2.0, count=20,
    )
    assert len(data["packets"]) == 60  # 3 packets per beacon
    assert len(data["tls_handshakes"]) == 20
    # Verify beacon target IP
    for pkt in data["packets"]:
        if pkt["src_ip"] == "192.0.2.10":
            assert pkt["dst_ip"] == "203.0.113.50"


def test_generate_dns_tunneling():
    """Test DNS tunneling traffic generation."""
    data = generate_dns_tunneling(
        1700000000.0, query_count=50,
    )
    assert len(data["dns_queries"]) == 50
    # Verify queries use test domain
    for q in data["dns_queries"]:
        assert q["query_name"].endswith(".data.exfil.test")


def test_generate_large_transfer():
    """Test large transfer generation."""
    data = generate_large_transfer(
        1700000000.0, total_bytes=1_000_000,
    )
    total = sum(pkt["length"] for pkt in data["packets"])
    assert total >= 1_000_000
    # Should have self-signed TLS
    assert len(data["tls_handshakes"]) == 1
    assert data["tls_handshakes"][0]["is_self_signed"] is True


def test_generate_synthetic_capture():
    """Test full synthetic capture generation."""
    data = generate_synthetic_capture(seed=42)
    assert "metadata" in data
    assert len(data["packets"]) > 100
    assert len(data["dns_queries"]) > 50
    assert data["metadata"]["injected_patterns"]


def test_generate_synthetic_capture_deterministic():
    """Test that the same seed produces identical data."""
    data1 = generate_synthetic_capture(seed=99)
    data2 = generate_synthetic_capture(seed=99)
    assert len(data1["packets"]) == len(data2["packets"])
    assert data1["packets"][0] == data2["packets"][0]


def test_save_synthetic_capture(tmp_path: Path):
    """Test saving synthetic capture to file."""
    output = tmp_path / "test_capture.json"
    path = save_synthetic_capture(output)
    assert path.exists()
    with open(path) as f:
        data = json.load(f)
    assert "metadata" in data
    assert len(data["packets"]) > 0


def test_all_ips_in_test_ranges():
    """Verify all IPs use RFC 5737 test ranges."""
    data = generate_synthetic_capture(seed=42)
    test_ranges = ["192.0.2.", "198.51.100.", "203.0.113."]

    for pkt in data["packets"]:
        src = pkt["src_ip"]
        dst = pkt["dst_ip"]
        assert any(src.startswith(r) for r in test_ranges), f"Invalid src IP: {src}"
        assert any(dst.startswith(r) for r in test_ranges), f"Invalid dst IP: {dst}"


def test_all_domains_use_test_tld():
    """Verify all domains use .test TLD."""
    data = generate_synthetic_capture(seed=42)
    for q in data["dns_queries"]:
        domain = q["query_name"]
        assert domain.endswith(".test"), f"Non-.test domain: {domain}"
