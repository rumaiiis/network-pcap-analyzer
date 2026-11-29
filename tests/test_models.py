"""Tests for data models."""

from pcap_analyzer.models import (
    AnalysisSummary,
    BeaconResult,
    ConnectionStats,
    DNSQuery,
    EventType,
    ExfilIndicator,
    HTTPRequest,
    Packet,
    Protocol,
    Severity,
    TLSHandshake,
    TimelineEvent,
)


def test_packet_creation():
    """Test creating a Packet dataclass."""
    pkt = Packet(
        timestamp=1700000000.0,
        src_ip="192.0.2.10",
        dst_ip="198.51.100.10",
        src_port=54321,
        dst_port=80,
        protocol=Protocol.TCP,
        length=500,
    )
    assert pkt.src_ip == "192.0.2.10"
    assert pkt.dst_port == 80
    assert pkt.protocol == Protocol.TCP
    assert pkt.payload == b""
    assert pkt.flags == {}


def test_packet_with_payload():
    """Test Packet with payload and flags."""
    pkt = Packet(
        timestamp=1700000000.0,
        src_ip="192.0.2.10",
        dst_ip="198.51.100.10",
        src_port=54321,
        dst_port=80,
        protocol=Protocol.TCP,
        length=500,
        payload=b"GET / HTTP/1.1",
        flags={"SYN": True, "ACK": False},
    )
    assert pkt.payload == b"GET / HTTP/1.1"
    assert pkt.flags["SYN"] is True


def test_dns_query_defaults():
    """Test DNSQuery default values."""
    q = DNSQuery(
        timestamp=1700000000.0,
        src_ip="192.0.2.10",
        query_name="www.example.test",
    )
    assert q.query_type == "A"
    assert q.response_ips == []
    assert q.response_code == 0


def test_http_request_defaults():
    """Test HTTPRequest default values."""
    req = HTTPRequest(
        timestamp=1700000000.0,
        src_ip="192.0.2.10",
        dst_ip="198.51.100.10",
        method="GET",
        host="www.example.test",
        path="/",
    )
    assert req.user_agent == ""
    assert req.content_length == 0
    assert req.status_code == 0


def test_tls_handshake_defaults():
    """Test TLSHandshake default values."""
    h = TLSHandshake(
        timestamp=1700000000.0,
        src_ip="192.0.2.10",
        dst_ip="198.51.100.10",
        sni="www.example.test",
    )
    assert h.tls_version == "1.2"
    assert h.cipher_suites == []
    assert h.is_self_signed is False


def test_beacon_result_creation():
    """Test BeaconResult dataclass."""
    b = BeaconResult(
        src_ip="192.0.2.10",
        dst_ip="203.0.113.50",
        dst_port=443,
        connection_count=20,
        mean_interval=60.0,
        std_dev=2.0,
        jitter_ratio=0.033,
        confidence=0.95,
        is_beacon=True,
    )
    assert b.is_beacon is True
    assert b.confidence == 0.95


def test_exfil_indicator():
    """Test ExfilIndicator dataclass."""
    ind = ExfilIndicator(
        indicator_type="large_transfer",
        src_ip="192.0.2.10",
        dst_ip="203.0.113.200",
        severity=Severity.HIGH,
        description="Large outbound transfer detected",
        total_bytes=50_000_000,
        confidence=0.8,
    )
    assert ind.severity == Severity.HIGH
    assert ind.total_bytes == 50_000_000


def test_timeline_event():
    """Test TimelineEvent dataclass."""
    event = TimelineEvent(
        timestamp=1700000000.0,
        event_type=EventType.BEACON,
        src_ip="192.0.2.10",
        dst_ip="203.0.113.50",
        description="Beacon detected",
        severity=Severity.HIGH,
    )
    assert event.event_type == EventType.BEACON
    assert event.details == {}


def test_analysis_summary_defaults():
    """Test AnalysisSummary default values."""
    summary = AnalysisSummary()
    assert summary.total_packets == 0
    assert summary.dns_queries == []
    assert summary.beacon_results == []
    assert summary.protocol_distribution == {}


def test_connection_stats():
    """Test ConnectionStats dataclass."""
    stats = ConnectionStats(
        src_ip="192.0.2.10",
        dst_ip="198.51.100.10",
        dst_port=80,
        protocol=Protocol.TCP,
        packet_count=100,
        total_bytes=150000,
    )
    assert stats.packet_count == 100
    assert stats.total_bytes == 150000


def test_protocol_enum():
    """Test Protocol enum values."""
    assert Protocol.TCP.value == "TCP"
    assert Protocol.UDP.value == "UDP"
    assert Protocol.ICMP.value == "ICMP"
    assert Protocol.OTHER.value == "OTHER"


def test_severity_enum():
    """Test Severity enum values."""
    assert Severity.INFO.value == "info"
    assert Severity.CRITICAL.value == "critical"
