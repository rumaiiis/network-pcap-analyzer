"""Command-line interface for the PCAP analyzer."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from pcap_analyzer import __version__
from pcap_analyzer.beacon_detector import detect_beacons, get_beacon_summary
from pcap_analyzer.dns_analyzer import (
    analyze_dns,
    extract_dns_queries,
)
from pcap_analyzer.exfil_detector import analyze_exfil, detect_dns_exfil, detect_large_transfers
from pcap_analyzer.http_analyzer import analyze_http, extract_http_requests
from pcap_analyzer.models import (
    AnalysisSummary,
    ConnectionStats,
    Protocol,
)
from pcap_analyzer.parser import auto_parse, load_json_dns_queries
from pcap_analyzer.reporter import generate_html_report
from pcap_analyzer.sample_data import save_synthetic_capture
from pcap_analyzer.timeline import build_timeline, format_timestamp, timeline_summary
from pcap_analyzer.tls_analyzer import analyze_tls, extract_tls_handshakes
from pcap_analyzer.geo_mapper import country_summary, lookup_many
from pcap_analyzer.ioc_extractor import extract_all, format_ioc_report
from pcap_analyzer.protocol_anomaly import anomaly_summary, detect_anomalies
from pcap_analyzer.session_recon import reconstruct_sessions, session_summary
from pcap_analyzer.threat_scorer import assess_threats, format_assessment


def _load_data(filepath: str) -> tuple:
    """Load and parse packet data from a file."""
    path = Path(filepath)
    if not path.exists():
        print(f"Error: File not found: {filepath}", file=sys.stderr)
        sys.exit(1)

    try:
        packets, dns_raw, http_raw, tls_raw = auto_parse(path)
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    return packets, dns_raw, http_raw, tls_raw


def _build_summary(
    packets: list,
    dns_raw: list,
    http_raw: list,
    tls_raw: list,
) -> AnalysisSummary:
    """Build a complete analysis summary."""
    # DNS
    dns_results = analyze_dns(packets, dns_raw)
    dns_queries = dns_results["queries"]

    # HTTP
    http_results = analyze_http(packets, http_raw)
    http_requests = http_results["requests"]

    # TLS
    tls_results = analyze_tls(packets, tls_raw)
    tls_handshakes = tls_results["handshakes"]

    # Beacon detection
    beacon_results = detect_beacons(packets)

    # Exfiltration detection
    exfil_results = analyze_exfil(packets, dns_queries)
    exfil_indicators = exfil_results["indicators"]

    # Timeline
    timeline = build_timeline(
        dns_queries=dns_queries,
        http_requests=http_requests,
        tls_handshakes=tls_handshakes,
        beacon_results=beacon_results,
        exfil_indicators=exfil_indicators,
    )

    # Connection stats
    from collections import defaultdict
    conn_map: dict[tuple, ConnectionStats] = {}
    for pkt in packets:
        key = (pkt.src_ip, pkt.dst_ip, pkt.dst_port, pkt.protocol)
        if key not in conn_map:
            conn_map[key] = ConnectionStats(
                src_ip=pkt.src_ip,
                dst_ip=pkt.dst_ip,
                dst_port=pkt.dst_port,
                protocol=pkt.protocol,
                first_seen=pkt.timestamp,
            )
        stats = conn_map[key]
        stats.packet_count += 1
        stats.total_bytes += pkt.length
        stats.last_seen = max(stats.last_seen, pkt.timestamp)

    # Protocol distribution
    proto_dist: dict[str, int] = {}
    for pkt in packets:
        name = pkt.protocol.value
        proto_dist[name] = proto_dist.get(name, 0) + 1

    # Unique IPs
    src_ips = {pkt.src_ip for pkt in packets}
    dst_ips = {pkt.dst_ip for pkt in packets}

    # Time range
    timestamps = [pkt.timestamp for pkt in packets]
    start_time = min(timestamps) if timestamps else 0.0
    end_time = max(timestamps) if timestamps else 0.0

    return AnalysisSummary(
        total_packets=len(packets),
        unique_src_ips=len(src_ips),
        unique_dst_ips=len(dst_ips),
        protocol_distribution=proto_dist,
        dns_queries=dns_queries,
        http_requests=http_requests,
        tls_handshakes=tls_handshakes,
        beacon_results=beacon_results,
        exfil_indicators=exfil_indicators,
        timeline=timeline,
        connection_stats=list(conn_map.values()),
        start_time=start_time,
        end_time=end_time,
        duration_seconds=end_time - start_time,
    )


def cmd_analyze(args: argparse.Namespace) -> None:
    """Run full analysis on a capture file."""
    packets, dns_raw, http_raw, tls_raw = _load_data(args.file)
    summary = _build_summary(packets, dns_raw, http_raw, tls_raw)

    print(f"=== PCAP Analysis Summary ===")
    print(f"File: {args.file}")
    print(f"Total packets: {summary.total_packets:,}")
    print(f"Unique source IPs: {summary.unique_src_ips}")
    print(f"Unique destination IPs: {summary.unique_dst_ips}")
    print(f"Duration: {summary.duration_seconds:.1f}s")
    print(f"Protocol distribution: {summary.protocol_distribution}")
    print()

    beacons = [b for b in summary.beacon_results if b.is_beacon]
    if beacons:
        print(f"[!] BEACONS DETECTED: {len(beacons)}")
        for b in beacons:
            print(
                f"    {b.src_ip} -> {b.dst_ip}:{b.dst_port} "
                f"interval={b.mean_interval:.1f}s "
                f"jitter={b.jitter_ratio:.4f} "
                f"confidence={b.confidence:.2f}"
            )
        print()

    if summary.exfil_indicators:
        print(f"[!] EXFILTRATION INDICATORS: {len(summary.exfil_indicators)}")
        for ind in summary.exfil_indicators:
            print(f"    [{ind.severity.value.upper()}] {ind.description}")
        print()

    tl_summary = timeline_summary(summary.timeline)
    print(f"Timeline events: {tl_summary['total_events']}")
    if tl_summary.get("severity_counts"):
        print(f"Severity breakdown: {tl_summary['severity_counts']}")

    if args.output:
        generate_html_report(summary, args.output)
        print(f"\nHTML report written to: {args.output}")


def cmd_dns(args: argparse.Namespace) -> None:
    """Analyze DNS traffic."""
    packets, dns_raw, _, _ = _load_data(args.file)
    results = analyze_dns(packets, dns_raw)

    print(f"=== DNS Analysis ===")
    print(f"Total queries: {results['total_queries']}")
    print(f"Unique domains: {results['unique_domains']}")
    print()

    freq = results["query_frequency"]
    if freq:
        print("Top queried domains:")
        for domain, count in list(freq.items())[:15]:
            print(f"  {count:>5}  {domain}")
        print()

    high_ent = results["high_entropy_domains"]
    if high_ent:
        print("High-entropy domains (possible encoded data):")
        for domain, entropy in high_ent[:10]:
            print(f"  entropy={entropy:.4f}  {domain}")
        print()

    tunneling = results["tunneling_indicators"]
    if tunneling:
        print("[!] DNS TUNNELING INDICATORS:")
        for ind in tunneling:
            print(
                f"  Domain: {ind['domain']}"
                f"  rate={ind['query_rate_per_hour']}/hr"
                f"  entropy={ind['avg_entropy']}"
                f"  confidence={ind['confidence']}"
            )
    else:
        print("No DNS tunneling indicators detected.")


def cmd_http(args: argparse.Namespace) -> None:
    """Analyze HTTP traffic."""
    packets, _, http_raw, _ = _load_data(args.file)
    results = analyze_http(packets, http_raw)

    print(f"=== HTTP Analysis ===")
    print(f"Total requests: {results['total_requests']}")
    print(f"Method distribution: {results['method_distribution']}")
    print()

    top = results["top_hosts"]
    if top:
        print("Top hosts:")
        for host, count in top:
            print(f"  {count:>5}  {host}")
        print()

    sus = results["suspicious_user_agents"]
    if sus:
        print("[!] Suspicious user agents:")
        for item in sus:
            req = item["request"]
            print(f"  {req.user_agent} -> {req.host}{req.path}")
        print()

    mal = results["malicious_uris"]
    if mal:
        print("[!] Malicious URI patterns:")
        for item in mal:
            req = item["request"]
            print(f"  {req.method} {req.host}{req.path}")


def cmd_tls(args: argparse.Namespace) -> None:
    """Analyze TLS traffic."""
    packets, _, _, tls_raw = _load_data(args.file)
    results = analyze_tls(packets, tls_raw)

    print(f"=== TLS Analysis ===")
    print(f"Total handshakes: {results['total_handshakes']}")
    print(f"TLS version distribution: {results['tls_version_distribution']}")
    print()

    sni_dist = results["sni_distribution"]
    if sni_dist:
        print("SNI distribution:")
        for sni, count in list(sni_dist.items())[:15]:
            print(f"  {count:>5}  {sni}")
        print()

    insecure = results["insecure_versions"]
    if insecure:
        print(f"[!] Insecure TLS versions: {len(insecure)} handshakes")
        for h in insecure[:10]:
            print(f"  TLS {h.tls_version}: {h.src_ip} -> {h.dst_ip} SNI={h.sni}")
        print()

    self_signed = results["self_signed"]
    if self_signed:
        print(f"[!] Self-signed certificates: {len(self_signed)} handshakes")
        for h in self_signed[:10]:
            print(f"  {h.src_ip} -> {h.dst_ip} SNI={h.sni}")


def cmd_beacon(args: argparse.Namespace) -> None:
    """Detect beaconing patterns."""
    packets, _, _, _ = _load_data(args.file)

    jitter_threshold = args.jitter_threshold
    min_connections = args.min_connections

    results = detect_beacons(
        packets,
        jitter_threshold=jitter_threshold,
        min_connections=min_connections,
    )
    summary = get_beacon_summary(results)

    print(f"=== Beacon Detection ===")
    print(f"Connection groups analyzed: {summary['total_connection_groups']}")
    print(f"Beacons detected: {summary['beacon_count']}")
    print(f"Jitter threshold: {jitter_threshold}")
    print(f"Min connections: {min_connections}")
    print()

    beacons = summary["beacons"]
    if beacons:
        for b in beacons:
            print(
                f"[!] BEACON: {b.src_ip} -> {b.dst_ip}:{b.dst_port}"
            )
            print(f"    Connections: {b.connection_count}")
            print(f"    Mean interval: {b.mean_interval:.2f}s")
            print(f"    Std deviation: {b.std_dev:.4f}s")
            print(f"    Jitter ratio: {b.jitter_ratio:.4f}")
            print(f"    Confidence: {b.confidence:.2%}")
            print(f"    First seen: {format_timestamp(b.first_seen)}")
            print(f"    Last seen: {format_timestamp(b.last_seen)}")
            print()
    else:
        print("No beaconing patterns detected.")


def cmd_exfil(args: argparse.Namespace) -> None:
    """Detect data exfiltration indicators."""
    packets, dns_raw, _, _ = _load_data(args.file)

    from pcap_analyzer.dns_analyzer import extract_dns_queries
    dns_queries = extract_dns_queries(packets, dns_raw)

    results = analyze_exfil(packets, dns_queries, args.threshold)

    print(f"=== Exfiltration Detection ===")
    print(f"Total indicators: {results['total_indicators']}")
    print(f"Critical: {results['critical_count']}")
    print(f"High: {results['high_count']}")
    print()

    for ind in results["indicators"]:
        print(f"[{ind.severity.value.upper()}] {ind.indicator_type}")
        print(f"  {ind.description}")
        print(f"  Confidence: {ind.confidence:.0%}")
        print()


def cmd_report(args: argparse.Namespace) -> None:
    """Generate HTML analysis report."""
    packets, dns_raw, http_raw, tls_raw = _load_data(args.file)
    summary = _build_summary(packets, dns_raw, http_raw, tls_raw)

    output = args.output or "report.html"
    generate_html_report(summary, output)
    print(f"HTML report generated: {output}")


def cmd_geo(args: argparse.Namespace) -> None:
    """Map IPs to geographic locations."""
    packets, _, _, _ = _load_data(args.file)

    all_ips = set()
    for pkt in packets:
        all_ips.add(pkt.src_ip)
        all_ips.add(pkt.dst_ip)

    geos = lookup_many(list(all_ips))
    countries = country_summary(geos)

    print(f"=== GeoIP Analysis ===")
    print(f"Unique IPs: {len(all_ips)}")
    print()
    print("Country distribution:")
    for country, count in countries.items():
        print(f"  {count:>4}  {country}")
    print()

    if args.verbose:
        print("IP details:")
        for ip, geo in sorted(geos.items()):
            print(f"  {ip:20s} {geo.country_code} {geo.city:15s} {geo.org}")


def cmd_anomalies(args: argparse.Namespace) -> None:
    """Detect protocol anomalies."""
    packets, _, _, _ = _load_data(args.file)
    anomalies = detect_anomalies(packets)
    summary = anomaly_summary(anomalies)

    print(f"=== Protocol Anomaly Detection ===")
    print(f"Total anomalies: {summary['total_anomalies']}")
    print(f"Risk score: {summary['total_score']:.1f}")
    print(f"High: {summary['high']} | Medium: {summary['medium']} | Low: {summary['low']}")
    print()

    for a in anomalies:
        print(f"[{a.severity.value.upper()}] {a.anomaly_type}")
        print(f"  {a.src_ip} -> {a.dst_ip}:{a.dst_port} ({a.protocol.value})")
        print(f"  {a.description}")
        print(f"  Packets: {a.packet_count} | Score: {a.score}")
        print()


def cmd_sessions(args: argparse.Namespace) -> None:
    """Reconstruct TCP sessions."""
    packets, _, _, _ = _load_data(args.file)
    sessions = reconstruct_sessions(packets)
    summary = session_summary(sessions)

    print(f"=== TCP Session Reconstruction ===")
    print(f"Total sessions: {summary['total']}")
    print(f"By state: {summary['by_state']}")
    print(f"Total bytes: {summary['total_bytes']:,}")
    print(f"Avg duration: {summary['avg_duration']:.2f}s")
    print()

    print("Top services:")
    for svc, count in list(summary["by_service"].items())[:10]:
        print(f"  {count:>4}  {svc}")
    print()

    if args.verbose:
        print("Session details:")
        for s in sessions[:20]:
            state_icon = {
                "completed": "+", "open": "~", "reset": "!", "partial": "?"
            }.get(s.state, "?")
            print(
                f"  [{state_icon}] {s.src_ip}:{s.src_port} -> "
                f"{s.dst_ip}:{s.dst_port} ({s.service_guess})"
            )
            print(
                f"      Packets: {s.total_packets} | "
                f"Bytes: {s.total_bytes:,} | "
                f"Duration: {s.duration:.2f}s"
            )


def cmd_iocs(args: argparse.Namespace) -> None:
    """Extract IOCs from capture data."""
    packets, dns_raw, http_raw, tls_raw = _load_data(args.file)
    summary = _build_summary(packets, dns_raw, http_raw, tls_raw)
    report = extract_all(summary, packets, include_private=args.include_private)
    print(format_ioc_report(report))

    if args.output:
        import json
        ioc_data = [
            {"type": ioc.ioc_type, "value": ioc.value, "count": ioc.count}
            for ioc in report.all_iocs
        ]
        Path(args.output).write_text(json.dumps(ioc_data, indent=2), encoding="utf-8")
        print(f"\nIOCs exported to: {args.output}")


def cmd_threats(args: argparse.Namespace) -> None:
    """Run aggregated threat assessment."""
    packets, dns_raw, http_raw, tls_raw = _load_data(args.file)
    summary = _build_summary(packets, dns_raw, http_raw, tls_raw)
    assessment = assess_threats(summary)
    print(format_assessment(assessment))


def cmd_generate(args: argparse.Namespace) -> None:
    """Generate synthetic sample data."""
    output = args.output or "samples/synthetic_capture.json"
    path = save_synthetic_capture(output)
    print(f"Synthetic capture data written to: {path}")


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser with all subcommands."""
    parser = argparse.ArgumentParser(
        prog="pcap-analyzer",
        description="Network PCAP analysis tool for security analysts",
        epilog=(
            "examples:\n"
            "  pcap-analyzer generate -o samples/demo.json             Generate synthetic capture\n"
            "  pcap-analyzer analyze capture.json -o report.html       Full analysis with report\n"
            "  pcap-analyzer dns capture.json                          DNS traffic analysis\n"
            "  pcap-analyzer http capture.json                         HTTP indicator detection\n"
            "  pcap-analyzer tls capture.json                          TLS version and cert checks\n"
            "  pcap-analyzer beacon capture.json --jitter-threshold 0.1\n"
            "  pcap-analyzer beacon capture.json --min-connections 10  Raise beacon threshold\n"
            "  pcap-analyzer exfil capture.json --threshold 5000000    Lower exfil byte threshold\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", help="Analysis commands")

    # analyze
    p_analyze = subparsers.add_parser("analyze", help="Run full analysis")
    p_analyze.add_argument("file", help="Path to PCAP or JSON capture file")
    p_analyze.add_argument("-o", "--output", help="Output HTML report path")
    p_analyze.set_defaults(func=cmd_analyze)

    # dns
    p_dns = subparsers.add_parser("dns", help="Analyze DNS traffic")
    p_dns.add_argument("file", help="Path to PCAP or JSON capture file")
    p_dns.set_defaults(func=cmd_dns)

    # http
    p_http = subparsers.add_parser("http", help="Analyze HTTP traffic")
    p_http.add_argument("file", help="Path to PCAP or JSON capture file")
    p_http.set_defaults(func=cmd_http)

    # tls
    p_tls = subparsers.add_parser("tls", help="Analyze TLS traffic")
    p_tls.add_argument("file", help="Path to PCAP or JSON capture file")
    p_tls.set_defaults(func=cmd_tls)

    # beacon
    p_beacon = subparsers.add_parser("beacon", help="Detect beaconing patterns")
    p_beacon.add_argument("file", help="Path to PCAP or JSON capture file")
    p_beacon.add_argument(
        "--jitter-threshold", type=float, default=0.15,
        help="Max jitter ratio for beacon detection (default: 0.15)",
    )
    p_beacon.add_argument(
        "--min-connections", type=int, default=5,
        help="Minimum connections to analyze (default: 5)",
    )
    p_beacon.set_defaults(func=cmd_beacon)

    # exfil
    p_exfil = subparsers.add_parser("exfil", help="Detect exfiltration indicators")
    p_exfil.add_argument("file", help="Path to PCAP or JSON capture file")
    p_exfil.add_argument(
        "--threshold", type=int, default=10_000_000,
        help="Large transfer threshold in bytes (default: 10000000)",
    )
    p_exfil.set_defaults(func=cmd_exfil)

    # report
    p_report = subparsers.add_parser("report", help="Generate HTML report")
    p_report.add_argument("file", help="Path to PCAP or JSON capture file")
    p_report.add_argument(
        "-o", "--output", default="report.html",
        help="Output HTML file path (default: report.html)",
    )
    p_report.set_defaults(func=cmd_report)

    # geo
    p_geo = subparsers.add_parser("geo", help="Map IPs to geographic locations")
    p_geo.add_argument("file", help="Path to PCAP or JSON capture file")
    p_geo.add_argument("-v", "--verbose", action="store_true", help="Show per-IP details")
    p_geo.set_defaults(func=cmd_geo)

    # anomalies
    p_anomalies = subparsers.add_parser("anomalies", help="Detect protocol anomalies")
    p_anomalies.add_argument("file", help="Path to PCAP or JSON capture file")
    p_anomalies.set_defaults(func=cmd_anomalies)

    # sessions
    p_sessions = subparsers.add_parser("sessions", help="Reconstruct TCP sessions")
    p_sessions.add_argument("file", help="Path to PCAP or JSON capture file")
    p_sessions.add_argument("-v", "--verbose", action="store_true", help="Show session details")
    p_sessions.set_defaults(func=cmd_sessions)

    # iocs
    p_iocs = subparsers.add_parser("iocs", help="Extract IOCs from capture")
    p_iocs.add_argument("file", help="Path to PCAP or JSON capture file")
    p_iocs.add_argument("-o", "--output", help="Export IOCs to JSON file")
    p_iocs.add_argument("--include-private", action="store_true", help="Include private/RFC1918 IPs")
    p_iocs.set_defaults(func=cmd_iocs)

    # threats
    p_threats = subparsers.add_parser("threats", help="Run aggregated threat assessment")
    p_threats.add_argument("file", help="Path to PCAP or JSON capture file")
    p_threats.set_defaults(func=cmd_threats)

    # generate (hidden utility)
    p_generate = subparsers.add_parser(
        "generate", help="Generate synthetic sample data",
    )
    p_generate.add_argument(
        "-o", "--output", default="samples/synthetic_capture.json",
        help="Output file path",
    )
    p_generate.set_defaults(func=cmd_generate)

    return parser


def main() -> None:
    """Entry point for the CLI."""
    parser = build_parser()
    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(0)

    args.func(args)


if __name__ == "__main__":
    main()
