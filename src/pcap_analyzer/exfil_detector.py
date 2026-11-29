"""Data exfiltration detection -- heuristics for identifying data theft patterns."""

from __future__ import annotations

from collections import defaultdict

from pcap_analyzer.models import (
    DNSQuery,
    ExfilIndicator,
    Packet,
    Severity,
)
from pcap_analyzer.dns_analyzer import (
    compute_subdomain_entropy,
    get_subdomain_labels,
)

# Default threshold for large outbound transfer (bytes)
LARGE_TRANSFER_THRESHOLD: int = 10_000_000  # 10 MB

# DNS tunneling thresholds
DNS_QUERY_RATE_THRESHOLD: int = 50  # queries per hour
DNS_ENTROPY_THRESHOLD: float = 3.5
DNS_SUBDOMAIN_LENGTH_THRESHOLD: int = 30


def detect_large_transfers(
    packets: list[Packet],
    threshold: int = LARGE_TRANSFER_THRESHOLD,
    internal_ranges: list[str] | None = None,
) -> list[ExfilIndicator]:
    """Detect large outbound data transfers to single destinations.

    Groups outbound traffic by destination and flags those exceeding
    the byte threshold.
    """
    if internal_ranges is None:
        internal_ranges = ["192.0.2.", "10.", "172.16.", "192.168."]

    # Aggregate bytes per (src_ip, dst_ip) pair
    transfer_map: defaultdict[tuple[str, str], int] = defaultdict(int)
    timestamps_map: defaultdict[tuple[str, str], float] = defaultdict(lambda: 0.0)

    for pkt in packets:
        # Only count outbound: from internal to external
        is_internal_src = any(pkt.src_ip.startswith(r) for r in internal_ranges)
        is_internal_dst = any(pkt.dst_ip.startswith(r) for r in internal_ranges)

        if is_internal_src and not is_internal_dst:
            key = (pkt.src_ip, pkt.dst_ip)
            transfer_map[key] += pkt.length
            if timestamps_map[key] == 0.0:
                timestamps_map[key] = pkt.timestamp

    indicators: list[ExfilIndicator] = []
    for (src_ip, dst_ip), total_bytes in transfer_map.items():
        if total_bytes > threshold:
            # Severity based on volume
            if total_bytes > threshold * 10:
                severity = Severity.CRITICAL
                confidence = 0.9
            elif total_bytes > threshold * 5:
                severity = Severity.HIGH
                confidence = 0.7
            else:
                severity = Severity.MEDIUM
                confidence = 0.5

            indicators.append(ExfilIndicator(
                indicator_type="large_transfer",
                src_ip=src_ip,
                dst_ip=dst_ip,
                severity=severity,
                description=(
                    f"Large outbound transfer: {total_bytes:,} bytes "
                    f"from {src_ip} to {dst_ip} "
                    f"(threshold: {threshold:,} bytes)"
                ),
                total_bytes=total_bytes,
                confidence=confidence,
                timestamp=timestamps_map[(src_ip, dst_ip)],
            ))

    indicators.sort(key=lambda x: x.total_bytes, reverse=True)
    return indicators


def detect_dns_exfil(
    dns_queries: list[DNSQuery],
    query_rate_threshold: int = DNS_QUERY_RATE_THRESHOLD,
    entropy_threshold: float = DNS_ENTROPY_THRESHOLD,
    subdomain_length_threshold: int = DNS_SUBDOMAIN_LENGTH_THRESHOLD,
    time_window_seconds: float = 3600.0,
) -> list[ExfilIndicator]:
    """Detect potential DNS-based data exfiltration.

    Flags domains exhibiting DNS tunneling characteristics:
    - High query rate
    - High entropy subdomains (encoded data)
    - Long subdomain strings
    - TXT record queries
    """
    # Group by base domain
    domain_groups: defaultdict[str, list[DNSQuery]] = defaultdict(list)
    for q in dns_queries:
        parts = q.query_name.rstrip(".").split(".")
        base = ".".join(parts[-2:]) if len(parts) >= 2 else q.query_name
        domain_groups[base].append(q)

    indicators: list[ExfilIndicator] = []

    for base_domain, queries in domain_groups.items():
        if len(queries) < 3:
            continue

        timestamps = sorted(q.timestamp for q in queries)
        duration = timestamps[-1] - timestamps[0] if len(timestamps) > 1 else 1.0
        if duration <= 0:
            duration = 1.0

        # Query rate per hour
        rate = len(queries) / (duration / time_window_seconds)

        # Subdomain entropy
        entropies = [
            compute_subdomain_entropy(q.query_name)
            for q in queries
            if get_subdomain_labels(q.query_name)
        ]
        avg_entropy = sum(entropies) / len(entropies) if entropies else 0.0

        # Subdomain lengths
        sub_lengths = [
            len(".".join(get_subdomain_labels(q.query_name)))
            for q in queries
            if get_subdomain_labels(q.query_name)
        ]
        avg_sub_len = sum(sub_lengths) / len(sub_lengths) if sub_lengths else 0.0

        # TXT query check
        has_txt = any(q.query_type == "TXT" for q in queries)

        # Scoring
        is_suspicious = (
            rate > query_rate_threshold
            and avg_entropy > entropy_threshold
            and avg_sub_len > subdomain_length_threshold
        )

        if not is_suspicious:
            continue

        confidence = 0.0
        if rate > query_rate_threshold:
            confidence += 0.3
        if avg_entropy > entropy_threshold:
            confidence += 0.3
        if avg_sub_len > subdomain_length_threshold:
            confidence += 0.2
        if has_txt:
            confidence += 0.2

        severity = Severity.HIGH if confidence > 0.7 else Severity.MEDIUM

        # Identify the most common source IP
        src_ips = [q.src_ip for q in queries]
        most_common_src = max(set(src_ips), key=src_ips.count) if src_ips else ""

        indicators.append(ExfilIndicator(
            indicator_type="dns_tunneling",
            src_ip=most_common_src,
            dst_ip=base_domain,
            severity=severity,
            description=(
                f"DNS tunneling indicator for {base_domain}: "
                f"{len(queries)} queries, "
                f"rate={rate:.1f}/hr, "
                f"avg_entropy={avg_entropy:.2f}, "
                f"avg_subdomain_len={avg_sub_len:.0f}"
            ),
            query_count=len(queries),
            avg_entropy=round(avg_entropy, 4),
            confidence=min(confidence, 1.0),
            timestamp=timestamps[0],
        ))

    indicators.sort(key=lambda x: x.confidence, reverse=True)
    return indicators


def detect_unusual_port_usage(
    packets: list[Packet],
    standard_ports: dict[int, str] | None = None,
) -> list[ExfilIndicator]:
    """Detect unusual protocols on standard ports.

    Looks for non-HTTP traffic on port 80, non-HTTPS on 443, etc.,
    which may indicate protocol tunneling.
    """
    if standard_ports is None:
        standard_ports = {
            80: "HTTP",
            443: "HTTPS",
            53: "DNS",
        }

    # Track unique (src, dst, port) combinations with significant data
    port_traffic: defaultdict[tuple[str, str, int], int] = defaultdict(int)
    timestamps_map: defaultdict[tuple[str, str, int], float] = defaultdict(lambda: 0.0)

    for pkt in packets:
        if pkt.dst_port in standard_ports:
            key = (pkt.src_ip, pkt.dst_ip, pkt.dst_port)
            port_traffic[key] += pkt.length
            if timestamps_map[key] == 0.0:
                timestamps_map[key] = pkt.timestamp

    indicators: list[ExfilIndicator] = []

    for (src_ip, dst_ip, port), total_bytes in port_traffic.items():
        if total_bytes > LARGE_TRANSFER_THRESHOLD:
            expected_proto = standard_ports.get(port, "unknown")
            indicators.append(ExfilIndicator(
                indicator_type="unusual_port_usage",
                src_ip=src_ip,
                dst_ip=dst_ip,
                severity=Severity.LOW,
                description=(
                    f"High volume on port {port} ({expected_proto}): "
                    f"{total_bytes:,} bytes from {src_ip} to {dst_ip}"
                ),
                total_bytes=total_bytes,
                confidence=0.3,
                timestamp=timestamps_map[(src_ip, dst_ip, port)],
            ))

    return indicators


def analyze_exfil(
    packets: list[Packet],
    dns_queries: list[DNSQuery],
    transfer_threshold: int = LARGE_TRANSFER_THRESHOLD,
) -> dict[str, object]:
    """Run full exfiltration analysis and return results dict."""
    large_transfers = detect_large_transfers(packets, transfer_threshold)
    dns_exfil = detect_dns_exfil(dns_queries)
    unusual_ports = detect_unusual_port_usage(packets)

    all_indicators = large_transfers + dns_exfil + unusual_ports
    all_indicators.sort(key=lambda x: x.confidence, reverse=True)

    return {
        "indicators": all_indicators,
        "large_transfers": large_transfers,
        "dns_tunneling": dns_exfil,
        "unusual_port_usage": unusual_ports,
        "total_indicators": len(all_indicators),
        "critical_count": sum(
            1 for i in all_indicators if i.severity == Severity.CRITICAL
        ),
        "high_count": sum(
            1 for i in all_indicators if i.severity == Severity.HIGH
        ),
    }
