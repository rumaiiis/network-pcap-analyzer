"""Tests for exfiltration detection module."""

from pcap_analyzer.exfil_detector import (
    analyze_exfil,
    detect_dns_exfil,
    detect_large_transfers,
    detect_unusual_port_usage,
)
from pcap_analyzer.models import DNSQuery, Packet, Protocol, Severity


def test_detect_large_transfers():
    """Test detection of large outbound data transfers."""
    packets = []
    # Create a large transfer from internal to external
    for i in range(100):
        packets.append(Packet(
            timestamp=1700000000.0 + i * 0.001,
            src_ip="192.0.2.10",
            dst_ip="203.0.113.200",
            src_port=50000,
            dst_port=443,
            protocol=Protocol.TCP,
            length=200_000,  # 200 KB each
        ))

    indicators = detect_large_transfers(packets, threshold=10_000_000)
    assert len(indicators) >= 1
    assert indicators[0].total_bytes == 20_000_000
    assert indicators[0].dst_ip == "203.0.113.200"


def test_detect_large_transfers_no_false_positive():
    """Test that normal-sized transfers are not flagged."""
    packets = [
        Packet(
            timestamp=1700000000.0,
            src_ip="192.0.2.10",
            dst_ip="198.51.100.10",
            src_port=50000,
            dst_port=80,
            protocol=Protocol.TCP,
            length=5000,
        ),
    ]
    indicators = detect_large_transfers(packets, threshold=10_000_000)
    assert len(indicators) == 0


def test_detect_dns_exfil(tunneling_dns_queries):
    """Test DNS exfiltration detection with tunneling data."""
    indicators = detect_dns_exfil(tunneling_dns_queries)
    assert len(indicators) >= 1
    # Should detect exfil.test
    domains = [ind.dst_ip for ind in indicators]
    assert "exfil.test" in domains


def test_detect_dns_exfil_no_false_positive(sample_dns_queries):
    """Test that normal DNS does not trigger exfil alerts."""
    indicators = detect_dns_exfil(sample_dns_queries)
    assert len(indicators) == 0


def test_detect_dns_exfil_severity(tunneling_dns_queries):
    """Test that DNS exfil indicators have appropriate severity."""
    indicators = detect_dns_exfil(tunneling_dns_queries)
    for ind in indicators:
        assert ind.severity in {Severity.MEDIUM, Severity.HIGH}
        assert ind.confidence > 0


def test_analyze_exfil_combined():
    """Test combined exfiltration analysis."""
    packets = []
    for i in range(100):
        packets.append(Packet(
            timestamp=1700000000.0 + i * 0.001,
            src_ip="192.0.2.10",
            dst_ip="203.0.113.200",
            src_port=50000,
            dst_port=443,
            protocol=Protocol.TCP,
            length=200_000,
        ))

    dns_queries = [
        DNSQuery(
            timestamp=1700000000.0,
            src_ip="192.0.2.10",
            query_name="www.example.test",
        ),
    ]

    results = analyze_exfil(packets, dns_queries)
    assert results["total_indicators"] >= 1
    assert isinstance(results["large_transfers"], list)
    assert isinstance(results["dns_tunneling"], list)
