"""Tests for timeline construction module."""

from pcap_analyzer.models import (
    BeaconResult,
    DNSQuery,
    EventType,
    ExfilIndicator,
    HTTPRequest,
    Severity,
    TLSHandshake,
)
from pcap_analyzer.timeline import (
    beacon_to_events,
    build_timeline,
    dns_to_events,
    exfil_to_events,
    filter_by_event_type,
    filter_by_severity,
    filter_by_time_range,
    format_timestamp,
    http_to_events,
    timeline_summary,
    tls_to_events,
)


def test_dns_to_events(sample_dns_queries):
    """Test converting DNS queries to timeline events."""
    events = dns_to_events(sample_dns_queries)
    assert len(events) == 3
    assert all(e.event_type == EventType.DNS_QUERY for e in events)


def test_http_to_events(sample_http_requests):
    """Test converting HTTP requests to timeline events."""
    events = http_to_events(sample_http_requests)
    assert len(events) == 3
    assert all(e.event_type == EventType.HTTP_REQUEST for e in events)


def test_tls_to_events(sample_tls_handshakes):
    """Test converting TLS handshakes to timeline events."""
    events = tls_to_events(sample_tls_handshakes)
    assert len(events) == 3
    # Self-signed should have medium severity
    self_signed_events = [e for e in events if e.severity == Severity.MEDIUM]
    assert len(self_signed_events) == 1


def test_beacon_to_events():
    """Test converting beacon results to timeline events."""
    beacons = [
        BeaconResult(
            src_ip="192.0.2.10",
            dst_ip="203.0.113.50",
            dst_port=443,
            connection_count=20,
            mean_interval=60.0,
            std_dev=2.0,
            jitter_ratio=0.033,
            confidence=0.95,
            first_seen=1700000000.0,
            last_seen=1700001200.0,
            is_beacon=True,
        ),
        BeaconResult(
            src_ip="192.0.2.11",
            dst_ip="198.51.100.10",
            dst_port=80,
            connection_count=5,
            mean_interval=300.0,
            std_dev=150.0,
            jitter_ratio=0.5,
            confidence=0.1,
            is_beacon=False,
        ),
    ]
    events = beacon_to_events(beacons)
    assert len(events) == 1  # Only the actual beacon
    assert events[0].event_type == EventType.BEACON


def test_exfil_to_events():
    """Test converting exfiltration indicators to timeline events."""
    indicators = [
        ExfilIndicator(
            indicator_type="large_transfer",
            src_ip="192.0.2.10",
            dst_ip="203.0.113.200",
            severity=Severity.HIGH,
            description="Large outbound transfer detected",
            timestamp=1700000000.0,
        ),
    ]
    events = exfil_to_events(indicators)
    assert len(events) == 1
    assert events[0].event_type == EventType.EXFIL


def test_build_timeline(sample_dns_queries, sample_http_requests):
    """Test building a unified timeline."""
    timeline = build_timeline(
        dns_queries=sample_dns_queries,
        http_requests=sample_http_requests,
    )
    assert len(timeline) == 6
    # Should be sorted by timestamp
    for i in range(len(timeline) - 1):
        assert timeline[i].timestamp <= timeline[i + 1].timestamp


def test_filter_by_time_range():
    """Test filtering timeline by time range."""
    events = [
        _make_event(1700000000.0),
        _make_event(1700000500.0),
        _make_event(1700001000.0),
    ]
    filtered = filter_by_time_range(events, start_time=1700000400.0)
    assert len(filtered) == 2

    filtered = filter_by_time_range(events, end_time=1700000600.0)
    assert len(filtered) == 2

    filtered = filter_by_time_range(
        events, start_time=1700000400.0, end_time=1700000600.0
    )
    assert len(filtered) == 1


def test_filter_by_event_type():
    """Test filtering timeline by event type."""
    events = [
        _make_event(1700000000.0, EventType.DNS_QUERY),
        _make_event(1700000001.0, EventType.HTTP_REQUEST),
        _make_event(1700000002.0, EventType.DNS_QUERY),
    ]
    filtered = filter_by_event_type(events, {EventType.DNS_QUERY})
    assert len(filtered) == 2


def test_filter_by_severity():
    """Test filtering timeline by minimum severity."""
    events = [
        _make_event(1700000000.0, severity=Severity.INFO),
        _make_event(1700000001.0, severity=Severity.HIGH),
        _make_event(1700000002.0, severity=Severity.MEDIUM),
    ]
    filtered = filter_by_severity(events, Severity.MEDIUM)
    assert len(filtered) == 2


def test_format_timestamp():
    """Test timestamp formatting."""
    result = format_timestamp(1700000000.0)
    assert "2023" in result
    assert "UTC" in result


def test_timeline_summary():
    """Test timeline summary generation."""
    events = [
        _make_event(1700000000.0, EventType.DNS_QUERY, Severity.INFO),
        _make_event(1700000500.0, EventType.BEACON, Severity.HIGH),
        _make_event(1700001000.0, EventType.EXFIL, Severity.CRITICAL),
    ]
    summary = timeline_summary(events)
    assert summary["total_events"] == 3
    assert summary["event_type_counts"]["dns_query"] == 1
    assert summary["severity_counts"]["high"] == 1


def test_timeline_summary_empty():
    """Test timeline summary with no events."""
    summary = timeline_summary([])
    assert summary["total_events"] == 0
    assert summary["time_range"] is None


def _make_event(
    ts: float,
    event_type: EventType = EventType.CONNECTION,
    severity: Severity = Severity.INFO,
) -> "TimelineEvent":
    """Helper to create a timeline event."""
    from pcap_analyzer.models import TimelineEvent
    return TimelineEvent(
        timestamp=ts,
        event_type=event_type,
        src_ip="192.0.2.10",
        dst_ip="198.51.100.10",
        description="Test event",
        severity=severity,
    )
