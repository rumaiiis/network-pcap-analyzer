"""Tests for beacon detection module."""

from pcap_analyzer.beacon_detector import (
    compute_confidence,
    compute_inter_arrival_times,
    compute_jitter_ratio,
    detect_beacons,
    get_beacon_summary,
    group_connections,
)
from pcap_analyzer.models import Packet, Protocol


def test_compute_inter_arrival_times():
    """Test inter-arrival time computation."""
    timestamps = [100.0, 160.0, 220.0, 280.0]
    intervals = compute_inter_arrival_times(timestamps)
    assert len(intervals) == 3
    assert all(abs(i - 60.0) < 0.01 for i in intervals)


def test_compute_inter_arrival_times_empty():
    """Test with too few timestamps."""
    assert compute_inter_arrival_times([]) == []
    assert compute_inter_arrival_times([100.0]) == []


def test_compute_jitter_ratio_perfect():
    """Test jitter ratio with perfectly regular intervals."""
    intervals = [60.0, 60.0, 60.0, 60.0]
    mean, std, ratio = compute_jitter_ratio(intervals)
    assert abs(mean - 60.0) < 0.01
    assert abs(std) < 0.01
    assert abs(ratio) < 0.01


def test_compute_jitter_ratio_high():
    """Test jitter ratio with irregular intervals."""
    intervals = [10.0, 120.0, 30.0, 200.0, 5.0]
    mean, std, ratio = compute_jitter_ratio(intervals)
    assert ratio > 0.5  # High jitter


def test_compute_jitter_ratio_empty():
    """Test jitter ratio with empty intervals."""
    mean, std, ratio = compute_jitter_ratio([])
    assert mean == 0.0
    assert ratio == float("inf")


def test_compute_confidence_high():
    """Test confidence score for strong beacon signal."""
    confidence = compute_confidence(
        jitter_ratio=0.05, connection_count=50, mean_interval=60.0,
    )
    assert confidence > 0.8


def test_compute_confidence_low():
    """Test confidence score for weak beacon signal."""
    confidence = compute_confidence(
        jitter_ratio=0.4, connection_count=3, mean_interval=60.0,
    )
    assert confidence < 0.3


def test_group_connections(sample_packets):
    """Test grouping packets by connection tuple."""
    groups = group_connections(sample_packets)
    assert len(groups) > 0
    # Check that each group has sorted timestamps
    for timestamps in groups.values():
        for i in range(len(timestamps) - 1):
            assert timestamps[i] <= timestamps[i + 1]


def test_detect_beacons_positive(beacon_packets):
    """Test beacon detection with clear beaconing pattern."""
    results = detect_beacons(beacon_packets, jitter_threshold=0.15, min_connections=5)
    beacons = [r for r in results if r.is_beacon]
    assert len(beacons) >= 1
    # The 203.0.113.50 connection should be flagged
    beacon_dsts = [b.dst_ip for b in beacons]
    assert "203.0.113.50" in beacon_dsts


def test_detect_beacons_confidence(beacon_packets):
    """Test that beacon confidence is high for clear patterns."""
    results = detect_beacons(beacon_packets, min_connections=5)
    beacons = [r for r in results if r.is_beacon and r.dst_ip == "203.0.113.50"]
    assert len(beacons) == 1
    assert beacons[0].confidence > 0.5


def test_detect_beacons_no_false_positive(sample_packets):
    """Test that normal traffic does not trigger beacon alerts."""
    results = detect_beacons(sample_packets, min_connections=5)
    beacons = [r for r in results if r.is_beacon]
    assert len(beacons) == 0


def test_get_beacon_summary(beacon_packets):
    """Test beacon summary generation."""
    results = detect_beacons(beacon_packets, min_connections=5)
    summary = get_beacon_summary(results)
    assert summary["beacon_count"] >= 1
    assert summary["total_connection_groups"] >= 1
