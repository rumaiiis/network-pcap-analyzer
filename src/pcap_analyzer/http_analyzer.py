"""HTTP traffic analysis -- request extraction and suspicious pattern detection."""

from __future__ import annotations

import re
from collections import Counter

from pcap_analyzer.models import HTTPRequest, Packet, Protocol

# User agents commonly seen in malware or attack tools
SUSPICIOUS_USER_AGENTS: list[str] = [
    "python-requests",
    "wget",
    "curl",
    "powershell",
    "java/",
    "go-http-client",
    "winhttp",
    "urlgrabber",
    "libwww-perl",
    "nmap",
    "nikto",
    "sqlmap",
    "dirbuster",
    "gobuster",
    "masscan",
    "zgrab",
]

# URI patterns associated with common attacks or malware callbacks
MALICIOUS_URI_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"/wp-admin/admin-ajax\.php\?action=", re.IGNORECASE),
    re.compile(r"/\.env", re.IGNORECASE),
    re.compile(r"/\.git/", re.IGNORECASE),
    re.compile(r"/etc/passwd", re.IGNORECASE),
    re.compile(r"/shell\.(php|asp|jsp)", re.IGNORECASE),
    re.compile(r"/c99\.(php|txt)", re.IGNORECASE),
    re.compile(r"/cmd\.(php|asp)", re.IGNORECASE),
    re.compile(r"\.\./\.\./", re.IGNORECASE),
    re.compile(r"/cgi-bin/.*\.sh", re.IGNORECASE),
    re.compile(r"/phpmyadmin", re.IGNORECASE),
    re.compile(r"<script>", re.IGNORECASE),
    re.compile(r"union\+select", re.IGNORECASE),
    re.compile(r"exec\(", re.IGNORECASE),
]

# Threshold for suspicious POST payload size (bytes)
SUSPICIOUS_POST_SIZE: int = 1_000_000  # 1 MB


def extract_http_requests(
    packets: list[Packet],
    raw_http: list[dict[str, object]] | None = None,
) -> list[HTTPRequest]:
    """Extract HTTP requests from packets and/or raw JSON data."""
    requests: list[HTTPRequest] = []

    if raw_http:
        for record in raw_http:
            requests.append(HTTPRequest(
                timestamp=float(record.get("timestamp", 0.0)),  # type: ignore[arg-type]
                src_ip=str(record.get("src_ip", "")),
                dst_ip=str(record.get("dst_ip", "")),
                method=str(record.get("method", "GET")),
                host=str(record.get("host", "")),
                path=str(record.get("path", "/")),
                user_agent=str(record.get("user_agent", "")),
                content_length=int(record.get("content_length", 0)),  # type: ignore[arg-type]
                status_code=int(record.get("status_code", 0)),  # type: ignore[arg-type]
                response_size=int(record.get("response_size", 0)),  # type: ignore[arg-type]
            ))
        return requests

    # Heuristic extraction from TCP port 80 packets
    for pkt in packets:
        if pkt.protocol != Protocol.TCP or pkt.dst_port != 80:
            continue
        if not pkt.payload:
            continue

        req = _parse_http_payload(pkt)
        if req is not None:
            requests.append(req)

    return requests


def _parse_http_payload(pkt: Packet) -> HTTPRequest | None:
    """Attempt to parse HTTP request from packet payload."""
    try:
        text = pkt.payload[:2048].decode("ascii", errors="replace")
    except Exception:
        return None

    lines = text.split("\r\n")
    if not lines:
        return None

    # Parse request line
    parts = lines[0].split(" ")
    if len(parts) < 2:
        return None

    method = parts[0]
    if method not in {"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"}:
        return None

    path = parts[1]
    host = ""
    user_agent = ""
    content_length = 0

    for line in lines[1:]:
        if not line:
            break
        lower = line.lower()
        if lower.startswith("host:"):
            host = line[5:].strip()
        elif lower.startswith("user-agent:"):
            user_agent = line[11:].strip()
        elif lower.startswith("content-length:"):
            try:
                content_length = int(line[15:].strip())
            except ValueError:
                pass

    return HTTPRequest(
        timestamp=pkt.timestamp,
        src_ip=pkt.src_ip,
        dst_ip=pkt.dst_ip,
        method=method,
        host=host,
        path=path,
        user_agent=user_agent,
        content_length=content_length,
    )


def detect_suspicious_user_agents(
    requests: list[HTTPRequest],
) -> list[tuple[HTTPRequest, str]]:
    """Find requests with suspicious user agent strings."""
    results: list[tuple[HTTPRequest, str]] = []
    for req in requests:
        ua_lower = req.user_agent.lower()
        for suspicious in SUSPICIOUS_USER_AGENTS:
            if suspicious in ua_lower:
                results.append((req, suspicious))
                break
    return results


def detect_malicious_uris(
    requests: list[HTTPRequest],
) -> list[tuple[HTTPRequest, str]]:
    """Find requests targeting known malicious URI patterns."""
    results: list[tuple[HTTPRequest, str]] = []
    for req in requests:
        for pattern in MALICIOUS_URI_PATTERNS:
            if pattern.search(req.path):
                results.append((req, pattern.pattern))
                break
    return results


def detect_large_posts(
    requests: list[HTTPRequest],
    threshold: int = SUSPICIOUS_POST_SIZE,
) -> list[HTTPRequest]:
    """Find POST requests with unusually large payloads."""
    return [
        req for req in requests
        if req.method == "POST" and req.content_length > threshold
    ]


def method_distribution(requests: list[HTTPRequest]) -> dict[str, int]:
    """Count HTTP methods used."""
    return dict(Counter(req.method for req in requests))


def top_hosts(requests: list[HTTPRequest], n: int = 10) -> list[tuple[str, int]]:
    """Return the top N most requested hosts."""
    return Counter(req.host for req in requests).most_common(n)


def analyze_http(
    packets: list[Packet],
    raw_http: list[dict[str, object]] | None = None,
) -> dict[str, object]:
    """Run full HTTP analysis and return results dict."""
    requests = extract_http_requests(packets, raw_http)

    suspicious_uas = detect_suspicious_user_agents(requests)
    malicious_uris = detect_malicious_uris(requests)
    large_posts = detect_large_posts(requests)

    return {
        "requests": requests,
        "total_requests": len(requests),
        "method_distribution": method_distribution(requests),
        "top_hosts": top_hosts(requests),
        "suspicious_user_agents": [
            {"request": r, "matched_pattern": p} for r, p in suspicious_uas
        ],
        "malicious_uris": [
            {"request": r, "matched_pattern": p} for r, p in malicious_uris
        ],
        "large_posts": large_posts,
    }
