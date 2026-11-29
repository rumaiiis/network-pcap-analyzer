"""Timeline construction -- build chronological event timelines from analysis results."""

from __future__ import annotations

from datetime import datetime, timezone

from pcap_analyzer.models import (
    BeaconResult,
    DNSQuery,
    EventType,
    ExfilIndicator,
    HTTPRequest,
    Severity,
    TLSHandshake,
    TimelineEvent,
)


def dns_to_events(queries: list[DNSQuery]) -> list[TimelineEvent]:
    """Convert DNS queries to timeline events."""
    events: list[TimelineEvent] = []
    for q in queries:
        events.append(TimelineEvent(
            timestamp=q.timestamp,
            event_type=EventType.DNS_QUERY,
            src_ip=q.src_ip,
            dst_ip="",
            description=f"DNS {q.query_type} query: {q.query_name}",
            severity=Severity.INFO,
            details={
                "query_name": q.query_name,
                "query_type": q.query_type,
                "response_code": q.response_code,
            },
        ))
    return events


def http_to_events(requests: list[HTTPRequest]) -> list[TimelineEvent]:
    """Convert HTTP requests to timeline events."""
    events: list[TimelineEvent] = []
    for r in requests:
        events.append(TimelineEvent(
            timestamp=r.timestamp,
            event_type=EventType.HTTP_REQUEST,
            src_ip=r.src_ip,
            dst_ip=r.dst_ip,
            description=f"HTTP {r.method} {r.host}{r.path}",
            severity=Severity.INFO,
            details={
                "method": r.method,
                "host": r.host,
                "path": r.path,
                "user_agent": r.user_agent,
                "status_code": r.status_code,
            },
        ))
    return events


def tls_to_events(handshakes: list[TLSHandshake]) -> list[TimelineEvent]:
    """Convert TLS handshakes to timeline events."""
    events: list[TimelineEvent] = []
    for h in handshakes:
        severity = Severity.INFO
        if h.is_self_signed:
            severity = Severity.MEDIUM

        events.append(TimelineEvent(
            timestamp=h.timestamp,
            event_type=EventType.TLS_HANDSHAKE,
            src_ip=h.src_ip,
            dst_ip=h.dst_ip,
            description=f"TLS {h.tls_version} handshake -- SNI: {h.sni}",
            severity=severity,
            details={
                "sni": h.sni,
                "tls_version": h.tls_version,
                "is_self_signed": int(h.is_self_signed),
            },
        ))
    return events


def beacon_to_events(results: list[BeaconResult]) -> list[TimelineEvent]:
    """Convert beacon detection results to timeline events."""
    events: list[TimelineEvent] = []
    for r in results:
        if not r.is_beacon:
            continue

        severity = Severity.HIGH if r.confidence > 0.7 else Severity.MEDIUM

        events.append(TimelineEvent(
            timestamp=r.first_seen,
            event_type=EventType.BEACON,
            src_ip=r.src_ip,
            dst_ip=r.dst_ip,
            description=(
                f"Beacon detected: {r.src_ip} -> {r.dst_ip}:{r.dst_port} "
                f"interval={r.mean_interval:.1f}s jitter={r.jitter_ratio:.4f} "
                f"count={r.connection_count}"
            ),
            severity=severity,
            details={
                "dst_port": r.dst_port,
                "mean_interval": r.mean_interval,
                "jitter_ratio": r.jitter_ratio,
                "connection_count": r.connection_count,
                "confidence": r.confidence,
            },
        ))
    return events


def exfil_to_events(indicators: list[ExfilIndicator]) -> list[TimelineEvent]:
    """Convert exfiltration indicators to timeline events."""
    events: list[TimelineEvent] = []
    for i in indicators:
        events.append(TimelineEvent(
            timestamp=i.timestamp,
            event_type=EventType.EXFIL,
            src_ip=i.src_ip,
            dst_ip=i.dst_ip,
            description=i.description,
            severity=i.severity,
            details={
                "indicator_type": i.indicator_type,
                "total_bytes": i.total_bytes,
                "confidence": i.confidence,
            },
        ))
    return events


def build_timeline(
    dns_queries: list[DNSQuery] | None = None,
    http_requests: list[HTTPRequest] | None = None,
    tls_handshakes: list[TLSHandshake] | None = None,
    beacon_results: list[BeaconResult] | None = None,
    exfil_indicators: list[ExfilIndicator] | None = None,
) -> list[TimelineEvent]:
    """Build a unified chronological timeline from all analysis results."""
    events: list[TimelineEvent] = []

    if dns_queries:
        events.extend(dns_to_events(dns_queries))
    if http_requests:
        events.extend(http_to_events(http_requests))
    if tls_handshakes:
        events.extend(tls_to_events(tls_handshakes))
    if beacon_results:
        events.extend(beacon_to_events(beacon_results))
    if exfil_indicators:
        events.extend(exfil_to_events(exfil_indicators))

    events.sort(key=lambda e: e.timestamp)
    return events


def filter_by_time_range(
    events: list[TimelineEvent],
    start_time: float | None = None,
    end_time: float | None = None,
) -> list[TimelineEvent]:
    """Filter timeline events by time range."""
    filtered = events
    if start_time is not None:
        filtered = [e for e in filtered if e.timestamp >= start_time]
    if end_time is not None:
        filtered = [e for e in filtered if e.timestamp <= end_time]
    return filtered


def filter_by_event_type(
    events: list[TimelineEvent],
    event_types: set[EventType],
) -> list[TimelineEvent]:
    """Filter timeline events by event type."""
    return [e for e in events if e.event_type in event_types]


def filter_by_severity(
    events: list[TimelineEvent],
    min_severity: Severity,
) -> list[TimelineEvent]:
    """Filter timeline events by minimum severity level."""
    severity_order = {
        Severity.INFO: 0,
        Severity.LOW: 1,
        Severity.MEDIUM: 2,
        Severity.HIGH: 3,
        Severity.CRITICAL: 4,
    }
    min_level = severity_order.get(min_severity, 0)
    return [
        e for e in events
        if severity_order.get(e.severity, 0) >= min_level
    ]


def format_timestamp(ts: float) -> str:
    """Format a Unix timestamp as human-readable UTC string."""
    dt = datetime.fromtimestamp(ts, tz=timezone.utc)
    return dt.strftime("%Y-%m-%d %H:%M:%S UTC")


def timeline_summary(events: list[TimelineEvent]) -> dict[str, object]:
    """Produce a summary of the timeline."""
    if not events:
        return {
            "total_events": 0,
            "event_type_counts": {},
            "severity_counts": {},
            "time_range": None,
        }

    type_counts: dict[str, int] = {}
    severity_counts: dict[str, int] = {}

    for e in events:
        type_name = e.event_type.value
        type_counts[type_name] = type_counts.get(type_name, 0) + 1
        sev_name = e.severity.value
        severity_counts[sev_name] = severity_counts.get(sev_name, 0) + 1

    return {
        "total_events": len(events),
        "event_type_counts": type_counts,
        "severity_counts": severity_counts,
        "time_range": {
            "start": format_timestamp(events[0].timestamp),
            "end": format_timestamp(events[-1].timestamp),
            "duration_seconds": events[-1].timestamp - events[0].timestamp,
        },
    }
