"""IOC extraction from packet data -- IPs, domains, URLs, hashes, file paths."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Optional

from pcap_analyzer.models import (
    AnalysisSummary,
    DNSQuery,
    HTTPRequest,
    Packet,
)


@dataclass
class ExtractedIOC:
    ioc_type: str
    value: str
    context: str = ""
    count: int = 1
    first_seen: float = 0.0
    last_seen: float = 0.0
    source_ips: list[str] = field(default_factory=list)


@dataclass
class IOCReport:
    total_iocs: int = 0
    unique_ips: list[ExtractedIOC] = field(default_factory=list)
    domains: list[ExtractedIOC] = field(default_factory=list)
    urls: list[ExtractedIOC] = field(default_factory=list)
    file_paths: list[ExtractedIOC] = field(default_factory=list)
    hashes: list[ExtractedIOC] = field(default_factory=list)

    @property
    def all_iocs(self) -> list[ExtractedIOC]:
        return self.unique_ips + self.domains + self.urls + self.file_paths + self.hashes


_PRIVATE_RANGES = [
    (0x0A000000, 0x0AFFFFFF),  # 10.0.0.0/8
    (0xAC100000, 0xAC1FFFFF),  # 172.16.0.0/12
    (0xC0A80000, 0xC0A8FFFF),  # 192.168.0.0/16
    (0x7F000000, 0x7FFFFFFF),  # 127.0.0.0/8
]

_HASH_PATTERNS = {
    "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
    "sha1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
}

_PATH_PATTERN = re.compile(
    r"(?:[A-Z]:\\[\w\\.-]+|/(?:tmp|var|etc|usr|home|opt|Windows|Users|ProgramData)"
    r"[/\\][\w./\\-]+)"
)

_URL_PATTERN = re.compile(
    r"https?://[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=-]+"
)


def _ip_to_int(ip: str) -> int:
    parts = ip.split(".")
    if len(parts) != 4:
        return 0
    try:
        return (int(parts[0]) << 24) | (int(parts[1]) << 16) | (int(parts[2]) << 8) | int(parts[3])
    except ValueError:
        return 0


def _is_private(ip: str) -> bool:
    val = _ip_to_int(ip)
    for start, end in _PRIVATE_RANGES:
        if start <= val <= end:
            return True
    return False


def extract_ips(
    packets: list[Packet],
    include_private: bool = False,
) -> list[ExtractedIOC]:
    ip_data: dict[str, ExtractedIOC] = {}

    for pkt in packets:
        for ip in (pkt.src_ip, pkt.dst_ip):
            if not include_private and _is_private(ip):
                continue
            if ip not in ip_data:
                ip_data[ip] = ExtractedIOC(
                    ioc_type="ipv4",
                    value=ip,
                    first_seen=pkt.timestamp,
                    last_seen=pkt.timestamp,
                )
            entry = ip_data[ip]
            entry.count += 1
            entry.last_seen = max(entry.last_seen, pkt.timestamp)
            if pkt.src_ip not in entry.source_ips:
                entry.source_ips.append(pkt.src_ip)

    result = sorted(ip_data.values(), key=lambda x: x.count, reverse=True)
    return result


def extract_domains(dns_queries: list[DNSQuery]) -> list[ExtractedIOC]:
    domain_data: dict[str, ExtractedIOC] = {}

    for q in dns_queries:
        name = q.query_name.rstrip(".")
        if not name or name in ("localhost", "local"):
            continue
        if name not in domain_data:
            domain_data[name] = ExtractedIOC(
                ioc_type="domain",
                value=name,
                first_seen=q.timestamp,
                last_seen=q.timestamp,
            )
        entry = domain_data[name]
        entry.count += 1
        entry.last_seen = max(entry.last_seen, q.timestamp)
        if q.src_ip not in entry.source_ips:
            entry.source_ips.append(q.src_ip)

    return sorted(domain_data.values(), key=lambda x: x.count, reverse=True)


def extract_from_payloads(packets: list[Packet]) -> tuple[
    list[ExtractedIOC], list[ExtractedIOC], list[ExtractedIOC]
]:
    url_counts: Counter[str] = Counter()
    path_counts: Counter[str] = Counter()
    hash_counts: dict[str, Counter[str]] = {
        "md5": Counter(), "sha1": Counter(), "sha256": Counter(),
    }

    for pkt in packets:
        if not pkt.payload:
            continue
        try:
            text = pkt.payload.decode("ascii", errors="ignore")
        except Exception:
            continue

        for url in _URL_PATTERN.findall(text):
            url_counts[url] += 1

        for path in _PATH_PATTERN.findall(text):
            path_counts[path] += 1

        for hash_type, pattern in _HASH_PATTERNS.items():
            for h in pattern.findall(text):
                if not h.startswith("0000") and len(set(h)) > 4:
                    hash_counts[hash_type][h] += 1

    urls = [
        ExtractedIOC(ioc_type="url", value=url, count=count)
        for url, count in url_counts.most_common(50)
    ]
    paths = [
        ExtractedIOC(ioc_type="file_path", value=path, count=count)
        for path, count in path_counts.most_common(50)
    ]
    hashes = []
    for hash_type, counts in hash_counts.items():
        for h, count in counts.most_common(20):
            hashes.append(ExtractedIOC(ioc_type=hash_type, value=h, count=count))

    return urls, paths, hashes


def extract_all(
    summary: AnalysisSummary,
    packets: list[Packet],
    include_private: bool = False,
) -> IOCReport:
    ips = extract_ips(packets, include_private=include_private)
    domains = extract_domains(summary.dns_queries)
    urls, paths, hashes = extract_from_payloads(packets)

    report = IOCReport(
        unique_ips=ips,
        domains=domains,
        urls=urls,
        file_paths=paths,
        hashes=hashes,
    )
    report.total_iocs = len(report.all_iocs)
    return report


def format_ioc_report(report: IOCReport) -> str:
    lines = [
        "=" * 60,
        "  IOC EXTRACTION REPORT",
        "=" * 60,
        f"  Total IOCs: {report.total_iocs}",
        f"  IPs: {len(report.unique_ips)} | Domains: {len(report.domains)} | "
        f"URLs: {len(report.urls)} | Paths: {len(report.file_paths)} | "
        f"Hashes: {len(report.hashes)}",
        "",
    ]

    if report.unique_ips:
        lines.append("  External IPs:")
        for ioc in report.unique_ips[:15]:
            lines.append(f"    {ioc.value:20s}  seen={ioc.count}")

    if report.domains:
        lines.append("\n  Domains:")
        for ioc in report.domains[:15]:
            lines.append(f"    {ioc.value:40s}  queries={ioc.count}")

    if report.urls:
        lines.append("\n  URLs:")
        for ioc in report.urls[:10]:
            lines.append(f"    {ioc.value[:70]}")

    if report.hashes:
        lines.append("\n  Hashes:")
        for ioc in report.hashes[:10]:
            lines.append(f"    [{ioc.ioc_type}] {ioc.value}")

    if report.file_paths:
        lines.append("\n  File Paths:")
        for ioc in report.file_paths[:10]:
            lines.append(f"    {ioc.value}")

    lines.append("=" * 60)
    return "\n".join(lines)
