"""Data models for network packet analysis."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Protocol(Enum):
    """Network protocol identifiers."""
    TCP = "TCP"
    UDP = "UDP"
    ICMP = "ICMP"
    OTHER = "OTHER"


class EventType(Enum):
    """Types of timeline events."""
    DNS_QUERY = "dns_query"
    HTTP_REQUEST = "http_request"
    TLS_HANDSHAKE = "tls_handshake"
    BEACON = "beacon"
    EXFIL = "exfil"
    CONNECTION = "connection"
    ALERT = "alert"


class Severity(Enum):
    """Alert severity levels."""
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class Packet:
    """Represents a single network packet."""
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: Protocol
    length: int
    payload: bytes = field(default_factory=bytes, repr=False)
    flags: dict[str, bool] = field(default_factory=dict)


@dataclass
class DNSQuery:
    """Represents a DNS query/response pair."""
    timestamp: float
    src_ip: str
    query_name: str
    query_type: str = "A"
    response_ips: list[str] = field(default_factory=list)
    response_code: int = 0
    ttl: int = 0


@dataclass
class HTTPRequest:
    """Represents an HTTP request."""
    timestamp: float
    src_ip: str
    dst_ip: str
    method: str
    host: str
    path: str
    user_agent: str = ""
    content_length: int = 0
    status_code: int = 0
    response_size: int = 0


@dataclass
class TLSHandshake:
    """Represents a TLS Client Hello with SNI."""
    timestamp: float
    src_ip: str
    dst_ip: str
    sni: str
    tls_version: str = "1.2"
    cipher_suites: list[str] = field(default_factory=list)
    is_self_signed: bool = False


@dataclass
class BeaconResult:
    """Result of beacon detection analysis."""
    src_ip: str
    dst_ip: str
    dst_port: int
    connection_count: int
    mean_interval: float
    std_dev: float
    jitter_ratio: float
    confidence: float
    first_seen: float = 0.0
    last_seen: float = 0.0
    is_beacon: bool = False


@dataclass
class ExfilIndicator:
    """Indicator of potential data exfiltration."""
    indicator_type: str
    src_ip: str
    dst_ip: str
    severity: Severity
    description: str
    total_bytes: int = 0
    query_count: int = 0
    avg_entropy: float = 0.0
    confidence: float = 0.0
    timestamp: float = 0.0


@dataclass
class TimelineEvent:
    """A single event on the analysis timeline."""
    timestamp: float
    event_type: EventType
    src_ip: str
    dst_ip: str
    description: str
    severity: Severity = Severity.INFO
    details: dict[str, str | int | float] = field(default_factory=dict)


@dataclass
class ConnectionStats:
    """Statistics for a connection tuple."""
    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: Protocol
    packet_count: int = 0
    total_bytes: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0


@dataclass
class AnalysisSummary:
    """Summary of all analysis results."""
    total_packets: int = 0
    unique_src_ips: int = 0
    unique_dst_ips: int = 0
    protocol_distribution: dict[str, int] = field(default_factory=dict)
    dns_queries: list[DNSQuery] = field(default_factory=list)
    http_requests: list[HTTPRequest] = field(default_factory=list)
    tls_handshakes: list[TLSHandshake] = field(default_factory=list)
    beacon_results: list[BeaconResult] = field(default_factory=list)
    exfil_indicators: list[ExfilIndicator] = field(default_factory=list)
    timeline: list[TimelineEvent] = field(default_factory=list)
    connection_stats: list[ConnectionStats] = field(default_factory=list)
    start_time: float = 0.0
    end_time: float = 0.0
    duration_seconds: float = 0.0
