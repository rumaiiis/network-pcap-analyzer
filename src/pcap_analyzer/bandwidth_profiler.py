"""Bandwidth profiling -- analyze traffic volume patterns per host/protocol/time."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from pcap_analyzer.models import Packet


@dataclass
class BandwidthBucket:
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    bytes_in: int = 0
    bytes_out: int = 0
    packets_in: int = 0
    packets_out: int = 0

    @property
    def total_bytes(self) -> int:
        return self.bytes_in + self.bytes_out

    @property
    def total_packets(self) -> int:
        return self.packets_in + self.packets_out


@dataclass
class HostProfile:
    ip_address: str = ""
    total_bytes_in: int = 0
    total_bytes_out: int = 0
    total_packets: int = 0
    protocols: dict[str, int] = field(default_factory=dict)
    top_destinations: list[tuple[str, int]] = field(default_factory=list)
    peak_bandwidth_bps: float = 0.0
    avg_bandwidth_bps: float = 0.0


@dataclass
class BandwidthReport:
    total_bytes: int = 0
    total_packets: int = 0
    duration_seconds: float = 0.0
    avg_bandwidth_mbps: float = 0.0
    peak_bandwidth_mbps: float = 0.0
    host_profiles: list[HostProfile] = field(default_factory=list)
    time_buckets: list[BandwidthBucket] = field(default_factory=list)
    top_talkers: list[tuple[str, int]] = field(default_factory=list)
    protocol_distribution: dict[str, int] = field(default_factory=dict)


def profile_bandwidth(
    packets: list[Packet],
    bucket_seconds: int = 60,
    internal_prefix: str = "192.0.2.",
) -> BandwidthReport:
    """Profile bandwidth usage from packet data."""
    if not packets:
        return BandwidthReport()

    sorted_packets = sorted(packets, key=lambda p: p.timestamp)
    start_time = sorted_packets[0].timestamp
    end_time = sorted_packets[-1].timestamp
    duration = max((end_time - start_time).total_seconds(), 1)

    host_data: dict[str, dict[str, Any]] = defaultdict(lambda: {
        "bytes_in": 0, "bytes_out": 0, "packets": 0,
        "protocols": defaultdict(int), "destinations": defaultdict(int),
    })

    bucket_data: dict[int, BandwidthBucket] = {}
    protocol_totals: dict[str, int] = defaultdict(int)
    total_bytes = 0

    for pkt in sorted_packets:
        size = pkt.length
        total_bytes += size
        protocol_totals[pkt.protocol] += size

        bucket_idx = int((pkt.timestamp - start_time).total_seconds() // bucket_seconds)
        if bucket_idx not in bucket_data:
            bucket_data[bucket_idx] = BandwidthBucket(
                timestamp=start_time + timedelta(seconds=bucket_idx * bucket_seconds)
            )

        is_outbound = pkt.src_ip.startswith(internal_prefix)

        if is_outbound:
            host_data[pkt.src_ip]["bytes_out"] += size
            host_data[pkt.src_ip]["packets"] += 1
            host_data[pkt.src_ip]["protocols"][pkt.protocol] += size
            host_data[pkt.src_ip]["destinations"][pkt.dst_ip] += size
            bucket_data[bucket_idx].bytes_out += size
            bucket_data[bucket_idx].packets_out += 1
        else:
            host_data[pkt.dst_ip]["bytes_in"] += size
            host_data[pkt.dst_ip]["packets"] += 1
            host_data[pkt.dst_ip]["protocols"][pkt.protocol] += size
            bucket_data[bucket_idx].bytes_in += size
            bucket_data[bucket_idx].packets_in += 1

    time_buckets = sorted(bucket_data.values(), key=lambda b: b.timestamp)
    peak_bps = max((b.total_bytes * 8 / bucket_seconds) for b in time_buckets) if time_buckets else 0

    host_profiles = []
    for ip, data in sorted(host_data.items(), key=lambda x: x[1]["bytes_out"] + x[1]["bytes_in"], reverse=True):
        total_host_bytes = data["bytes_in"] + data["bytes_out"]
        host_profiles.append(HostProfile(
            ip_address=ip,
            total_bytes_in=data["bytes_in"],
            total_bytes_out=data["bytes_out"],
            total_packets=data["packets"],
            protocols=dict(data["protocols"]),
            top_destinations=sorted(data["destinations"].items(), key=lambda x: -x[1])[:5],
            peak_bandwidth_bps=0,
            avg_bandwidth_bps=(total_host_bytes * 8 / duration) if duration > 0 else 0,
        ))

    top_talkers = [(hp.ip_address, hp.total_bytes_in + hp.total_bytes_out)
                   for hp in host_profiles[:10]]

    return BandwidthReport(
        total_bytes=total_bytes,
        total_packets=len(sorted_packets),
        duration_seconds=duration,
        avg_bandwidth_mbps=round(total_bytes * 8 / duration / 1_000_000, 2) if duration > 0 else 0,
        peak_bandwidth_mbps=round(peak_bps / 1_000_000, 2),
        host_profiles=host_profiles[:20],
        time_buckets=time_buckets,
        top_talkers=top_talkers,
        protocol_distribution=dict(protocol_totals),
    )


def format_bandwidth_report(report: BandwidthReport) -> str:
    """Format bandwidth report as terminal text."""
    lines = [
        "Bandwidth Profile",
        "=" * 60,
        f"Duration:        {report.duration_seconds:.0f}s",
        f"Total traffic:   {report.total_bytes / 1_000_000:.1f}MB ({report.total_packets} packets)",
        f"Avg bandwidth:   {report.avg_bandwidth_mbps:.2f} Mbps",
        f"Peak bandwidth:  {report.peak_bandwidth_mbps:.2f} Mbps",
        "",
        "Protocol Distribution:",
    ]
    for proto, bytes_count in sorted(report.protocol_distribution.items(), key=lambda x: -x[1]):
        pct = bytes_count / report.total_bytes * 100 if report.total_bytes > 0 else 0
        lines.append(f"  {proto:<10s} {bytes_count / 1_000_000:>8.1f}MB ({pct:.1f}%)")

    lines.extend(["", "Top Talkers:"])
    for ip, total in report.top_talkers[:10]:
        lines.append(f"  {ip:<20s} {total / 1_000_000:>8.1f}MB")

    return "\n".join(lines)
