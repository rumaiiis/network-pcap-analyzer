"""Beacon detection -- identify periodic C2 callback patterns in network traffic."""

from __future__ import annotations

import math
from collections import defaultdict

from pcap_analyzer.models import BeaconResult, Packet


def group_connections(
    packets: list[Packet],
) -> dict[tuple[str, str, int], list[float]]:
    """Group packet timestamps by (src_ip, dst_ip, dst_port).

    Returns a mapping from connection tuple to sorted list of timestamps.
    """
    groups: defaultdict[tuple[str, str, int], list[float]] = defaultdict(list)

    for pkt in packets:
        key = (pkt.src_ip, pkt.dst_ip, pkt.dst_port)
        groups[key].append(pkt.timestamp)

    # Sort timestamps within each group
    for key in groups:
        groups[key].sort()

    return dict(groups)


def compute_inter_arrival_times(timestamps: list[float]) -> list[float]:
    """Compute inter-arrival times between consecutive timestamps."""
    if len(timestamps) < 2:
        return []
    return [timestamps[i + 1] - timestamps[i] for i in range(len(timestamps) - 1)]


def compute_jitter_ratio(intervals: list[float]) -> tuple[float, float, float]:
    """Compute mean, standard deviation, and jitter ratio of intervals.

    Jitter ratio = std_dev / mean.  A low jitter ratio indicates
    regular, periodic connections -- a hallmark of C2 beaconing.

    Returns:
        Tuple of (mean_interval, std_dev, jitter_ratio).
    """
    if not intervals:
        return 0.0, 0.0, float("inf")

    n = len(intervals)
    mean = sum(intervals) / n

    if mean <= 0:
        return 0.0, 0.0, float("inf")

    variance = sum((x - mean) ** 2 for x in intervals) / n
    std_dev = math.sqrt(variance)
    jitter_ratio = std_dev / mean

    return mean, std_dev, jitter_ratio


def compute_confidence(
    jitter_ratio: float,
    connection_count: int,
    mean_interval: float,
    jitter_threshold: float = 0.15,
) -> float:
    """Compute confidence score for beacon detection.

    Higher confidence means stronger beacon indicator.  Factors:
    - Lower jitter ratio -> higher confidence
    - More connections -> higher confidence
    - Reasonable interval range (10s to 3600s) -> higher confidence
    """
    if jitter_ratio >= jitter_threshold * 3:
        return 0.0

    # Jitter component: lower is better
    jitter_score = max(0.0, 1.0 - (jitter_ratio / (jitter_threshold * 2)))

    # Connection count component
    if connection_count < 5:
        count_score = 0.0
    elif connection_count < 10:
        count_score = 0.3
    elif connection_count < 20:
        count_score = 0.6
    elif connection_count < 50:
        count_score = 0.8
    else:
        count_score = 1.0

    # Interval range component (10s to 3600s is typical for beaconing)
    if 10.0 <= mean_interval <= 3600.0:
        interval_score = 1.0
    elif 5.0 <= mean_interval <= 7200.0:
        interval_score = 0.5
    else:
        interval_score = 0.2

    confidence = (jitter_score * 0.5) + (count_score * 0.3) + (interval_score * 0.2)
    return round(min(confidence, 1.0), 4)


def detect_beacons(
    packets: list[Packet],
    jitter_threshold: float = 0.15,
    min_connections: int = 5,
) -> list[BeaconResult]:
    """Detect potential C2 beaconing patterns in network traffic.

    Algorithm:
    1. Group connections by (src_ip, dst_ip, dst_port)
    2. Sort by timestamp
    3. Compute inter-arrival times
    4. Calculate mean and standard deviation of intervals
    5. If std_dev / mean < jitter_threshold AND count > min_connections:
       flag as potential beacon
    6. Report interval, jitter ratio, connection count, confidence score

    Args:
        packets: List of network packets to analyze.
        jitter_threshold: Maximum jitter ratio (std_dev/mean) to consider
            as beaconing.  Default 0.15 (15% variation).
        min_connections: Minimum number of connections to analyze.

    Returns:
        List of BeaconResult objects for detected beacons, sorted by
        confidence (descending).
    """
    groups = group_connections(packets)
    results: list[BeaconResult] = []

    for (src_ip, dst_ip, dst_port), timestamps in groups.items():
        if len(timestamps) < min_connections:
            continue

        intervals = compute_inter_arrival_times(timestamps)
        if not intervals:
            continue

        mean_interval, std_dev, jitter_ratio = compute_jitter_ratio(intervals)

        is_beacon = jitter_ratio < jitter_threshold and len(timestamps) >= min_connections
        confidence = compute_confidence(
            jitter_ratio, len(timestamps), mean_interval, jitter_threshold
        )

        results.append(BeaconResult(
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=dst_port,
            connection_count=len(timestamps),
            mean_interval=round(mean_interval, 2),
            std_dev=round(std_dev, 4),
            jitter_ratio=round(jitter_ratio, 4),
            confidence=confidence,
            first_seen=timestamps[0],
            last_seen=timestamps[-1],
            is_beacon=is_beacon,
        ))

    # Sort by confidence descending, then by connection count
    results.sort(key=lambda r: (-r.confidence, -r.connection_count))

    return results


def get_beacon_summary(results: list[BeaconResult]) -> dict[str, object]:
    """Produce a summary of beacon detection results."""
    beacons = [r for r in results if r.is_beacon]
    return {
        "total_connection_groups": len(results),
        "beacon_count": len(beacons),
        "beacons": beacons,
        "highest_confidence": beacons[0].confidence if beacons else 0.0,
    }
