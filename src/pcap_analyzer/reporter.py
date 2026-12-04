"""HTML report generation -- dark-themed dashboard with inline CSS."""

from __future__ import annotations

import math
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from pcap_analyzer.models import (
    AnalysisSummary,
    BeaconResult,
    ExfilIndicator,
    Severity,
    TimelineEvent,
)
from pcap_analyzer.timeline import format_timestamp


_PROTO_COLORS = {
    "DNS": "#3b82f6",
    "HTTP": "#22c55e",
    "TLS": "#a855f7",
    "TCP": "#f59e0b",
    "UDP": "#06b6d4",
    "ICMP": "#ec4899",
}


def _build_proto_donut_svg(data: dict[str, int], size: int = 190) -> str:
    """Build a protocol distribution donut chart."""
    total = sum(data.values())
    if total == 0:
        return ""
    cx, cy, r = size // 2, size // 2, size // 2 - 18
    circumference = 2 * math.pi * r
    offset = 0
    slices, legend = [], []
    fallback = ["#84cc16", "#f97316", "#14b8a6", "#e879f9"]
    for i, (proto, count) in enumerate(sorted(data.items(), key=lambda x: -x[1])):
        pct = count / total
        dash = pct * circumference
        color = _PROTO_COLORS.get(proto, fallback[i % len(fallback)])
        slices.append(
            f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" '
            f'stroke="{color}" stroke-width="30" '
            f'stroke-dasharray="{dash:.1f} {circumference - dash:.1f}" '
            f'stroke-dashoffset="{-offset:.1f}" '
            f'transform="rotate(-90 {cx} {cy})"/>'
        )
        offset += dash
        legend.append(
            f'<text x="{size + 10}" y="{26 + len(legend) * 20}" fill="{color}" '
            f'font-size="12" font-family="monospace">'
            f'● {proto} ({count}, {pct*100:.0f}%)</text>'
        )
    return (
        f'<svg width="{size + 180}" height="{max(size, 26 + len(legend) * 20)}" '
        f'xmlns="http://www.w3.org/2000/svg">'
        f'<circle cx="{cx}" cy="{cy}" r="{r - 15}" fill="#0f172a"/>'
        + "".join(slices)
        + f'<text x="{cx}" y="{cy + 6}" fill="#f1f5f9" font-size="18" '
        f'text-anchor="middle" font-family="monospace" font-weight="bold">'
        f'{total:,}</text>'
        + "".join(legend) + "</svg>"
    )


def _build_dns_top_queries_svg(dns_queries: list, width: int = 500, top_n: int = 10) -> str:
    """Build a horizontal bar chart of top DNS queries."""
    if not dns_queries:
        return ""
    domain_counts: Counter[str] = Counter()
    for q in dns_queries:
        domain_counts[q.query_name] += 1
    top = domain_counts.most_common(top_n)
    if not top:
        return ""

    bar_h = 24
    gap = 5
    label_w = 200
    chart_w = width - label_w - 50
    total_h = len(top) * (bar_h + gap) + gap
    max_val = top[0][1] or 1

    lines = [f'<svg width="{width}" height="{total_h}" xmlns="http://www.w3.org/2000/svg">']
    y = gap
    for domain, count in top:
        bar_w = int((count / max_val) * chart_w)
        display = domain[:28] if len(domain) > 28 else domain
        lines.append(
            f'<text x="{label_w - 6}" y="{y + bar_h - 8}" fill="#94a3b8" '
            f'font-size="11" text-anchor="end" font-family="monospace">'
            f'{_escape_html(display)}</text>'
            f'<rect x="{label_w}" y="{y}" width="{bar_w}" height="{bar_h - 3}" '
            f'rx="3" fill="#3b82f6" opacity="0.8"/>'
            f'<text x="{label_w + bar_w + 6}" y="{y + bar_h - 8}" fill="#eee" '
            f'font-size="11" font-family="monospace">{count}</text>'
        )
        y += bar_h + gap
    lines.append("</svg>")
    return "\n".join(lines)


def _build_traffic_timeline_svg(timeline: list[TimelineEvent], width: int = 700) -> str:
    """Build a mini traffic volume timeline as SVG area chart."""
    if not timeline or len(timeline) < 2:
        return ""
    def _ts(t):
        return t.timestamp() if hasattr(t, 'timestamp') and callable(t.timestamp) else float(t)
    t_min = _ts(timeline[0].timestamp)
    t_max = _ts(timeline[-1].timestamp)
    span = t_max - t_min or 1

    n_buckets = 60
    bucket_size = span / n_buckets
    buckets = [0] * n_buckets
    for evt in timeline:
        idx = min(int((_ts(evt.timestamp) - t_min) / bucket_size), n_buckets - 1)
        buckets[idx] += 1

    h = 80
    pad_x = 40
    chart_w = width - pad_x * 2
    max_b = max(buckets) or 1

    points = []
    for i, count in enumerate(buckets):
        x = pad_x + (i / (n_buckets - 1)) * chart_w
        y = h - 10 - ((count / max_b) * (h - 20))
        points.append(f"{x:.0f},{y:.0f}")

    poly_points = f"{pad_x},{h - 10} " + " ".join(points) + f" {width - pad_x},{h - 10}"

    return (
        f'<svg width="{width}" height="{h}" xmlns="http://www.w3.org/2000/svg">'
        f'<line x1="{pad_x}" y1="{h - 10}" x2="{width - pad_x}" y2="{h - 10}" '
        f'stroke="#334155" stroke-width="1"/>'
        f'<polygon points="{poly_points}" fill="#3b82f6" opacity="0.3"/>'
        f'<polyline points="{" ".join(points)}" fill="none" stroke="#3b82f6" stroke-width="2"/>'
        f'<text x="{pad_x}" y="{h}" fill="#64748b" font-size="9" font-family="monospace">'
        f'{format_timestamp(timeline[0].timestamp)}</text>'
        f'<text x="{width - pad_x}" y="{h}" fill="#64748b" font-size="9" '
        f'text-anchor="end" font-family="monospace">'
        f'{format_timestamp(timeline[-1].timestamp)}</text>'
        f'</svg>'
    )


def _severity_color(severity: Severity) -> str:
    """Map severity to CSS color."""
    colors = {
        Severity.INFO: "#6b7280",
        Severity.LOW: "#3b82f6",
        Severity.MEDIUM: "#f59e0b",
        Severity.HIGH: "#ef4444",
        Severity.CRITICAL: "#dc2626",
    }
    return colors.get(severity, "#6b7280")


def _severity_badge(severity: Severity) -> str:
    """Generate an HTML severity badge."""
    color = _severity_color(severity)
    return (
        f'<span style="background:{color};color:#fff;padding:2px 8px;'
        f'border-radius:4px;font-size:0.75rem;font-weight:600;">'
        f'{severity.value.upper()}</span>'
    )


def _escape_html(text: str) -> str:
    """Escape HTML special characters."""
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#x27;")
    )


CSS = """
:root {
    --bg-primary: #0f172a;
    --bg-secondary: #1e293b;
    --bg-card: #1e293b;
    --bg-table-header: #334155;
    --bg-table-row-hover: #334155;
    --text-primary: #f1f5f9;
    --text-secondary: #94a3b8;
    --text-muted: #64748b;
    --border-color: #334155;
    --accent-blue: #3b82f6;
    --accent-green: #22c55e;
    --accent-red: #ef4444;
    --accent-yellow: #f59e0b;
    --accent-purple: #a855f7;
}

* {
    margin: 0;
    padding: 0;
    box-sizing: border-box;
}

body {
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, monospace;
    background: var(--bg-primary);
    color: var(--text-primary);
    line-height: 1.6;
    padding: 2rem;
    max-width: 1400px;
    margin: 0 auto;
}

h1 {
    font-size: 1.75rem;
    margin-bottom: 0.5rem;
    color: var(--text-primary);
}

h2 {
    font-size: 1.25rem;
    margin-bottom: 1rem;
    color: var(--accent-blue);
    border-bottom: 1px solid var(--border-color);
    padding-bottom: 0.5rem;
}

h3 {
    font-size: 1rem;
    margin-bottom: 0.5rem;
    color: var(--text-secondary);
}

.header {
    text-align: center;
    margin-bottom: 2rem;
    padding: 1.5rem;
    background: var(--bg-secondary);
    border-radius: 8px;
    border: 1px solid var(--border-color);
}

.header .subtitle {
    color: var(--text-secondary);
    font-size: 0.9rem;
}

.stats-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 1rem;
    margin-bottom: 2rem;
}

.stat-card {
    background: var(--bg-card);
    border: 1px solid var(--border-color);
    border-radius: 8px;
    padding: 1.25rem;
    text-align: center;
}

.stat-card .value {
    font-size: 2rem;
    font-weight: 700;
    color: var(--accent-blue);
}

.stat-card .label {
    font-size: 0.8rem;
    color: var(--text-muted);
    text-transform: uppercase;
    letter-spacing: 0.05em;
}

.stat-card.alert .value {
    color: var(--accent-red);
}

.stat-card.warning .value {
    color: var(--accent-yellow);
}

.stat-card.success .value {
    color: var(--accent-green);
}

.section {
    background: var(--bg-secondary);
    border: 1px solid var(--border-color);
    border-radius: 8px;
    padding: 1.5rem;
    margin-bottom: 1.5rem;
}

table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.85rem;
}

th {
    background: var(--bg-table-header);
    padding: 0.75rem;
    text-align: left;
    color: var(--text-secondary);
    font-weight: 600;
    border-bottom: 2px solid var(--border-color);
}

td {
    padding: 0.6rem 0.75rem;
    border-bottom: 1px solid var(--border-color);
    color: var(--text-primary);
}

tr:hover td {
    background: var(--bg-table-row-hover);
}

.timeline-event {
    display: flex;
    align-items: flex-start;
    gap: 1rem;
    padding: 0.75rem 0;
    border-bottom: 1px solid var(--border-color);
}

.timeline-event:last-child {
    border-bottom: none;
}

.timeline-time {
    font-size: 0.75rem;
    color: var(--text-muted);
    min-width: 160px;
    font-family: monospace;
}

.timeline-desc {
    flex: 1;
    font-size: 0.85rem;
}

.alert-box {
    padding: 1rem;
    border-radius: 8px;
    margin-bottom: 1rem;
    border-left: 4px solid;
}

.alert-box.critical {
    background: rgba(220, 38, 38, 0.1);
    border-left-color: var(--accent-red);
}

.alert-box.high {
    background: rgba(239, 68, 68, 0.1);
    border-left-color: var(--accent-red);
}

.alert-box.medium {
    background: rgba(245, 158, 11, 0.1);
    border-left-color: var(--accent-yellow);
}

.confidence-bar {
    height: 6px;
    background: var(--bg-primary);
    border-radius: 3px;
    overflow: hidden;
    margin-top: 4px;
}

.confidence-fill {
    height: 100%;
    border-radius: 3px;
    transition: width 0.3s;
}

.footer {
    text-align: center;
    padding: 1.5rem;
    color: var(--text-muted);
    font-size: 0.8rem;
    border-top: 1px solid var(--border-color);
    margin-top: 2rem;
}

code {
    background: var(--bg-primary);
    padding: 0.1rem 0.4rem;
    border-radius: 3px;
    font-size: 0.85em;
    color: var(--accent-purple);
}
"""


def _render_connection_summary(summary: AnalysisSummary) -> str:
    """Render the connection summary section."""
    alert_class = "alert" if summary.exfil_indicators else ""
    beacon_count = sum(1 for b in summary.beacon_results if b.is_beacon)
    exfil_count = len(summary.exfil_indicators)

    proto_items = "".join(
        f"<tr><td>{_escape_html(proto)}</td><td>{count}</td></tr>"
        for proto, count in sorted(
            summary.protocol_distribution.items(), key=lambda x: -x[1]
        )
    )

    return f"""
    <div class="stats-grid">
        <div class="stat-card">
            <div class="value">{summary.total_packets:,}</div>
            <div class="label">Total Packets</div>
        </div>
        <div class="stat-card">
            <div class="value">{summary.unique_src_ips}</div>
            <div class="label">Source IPs</div>
        </div>
        <div class="stat-card">
            <div class="value">{summary.unique_dst_ips}</div>
            <div class="label">Destination IPs</div>
        </div>
        <div class="stat-card {'alert' if beacon_count else ''}">
            <div class="value">{beacon_count}</div>
            <div class="label">Beacons Detected</div>
        </div>
        <div class="stat-card {'alert' if exfil_count else 'success'}">
            <div class="value">{exfil_count}</div>
            <div class="label">Exfil Indicators</div>
        </div>
        <div class="stat-card">
            <div class="value">{summary.duration_seconds:.0f}s</div>
            <div class="label">Capture Duration</div>
        </div>
    </div>

    <div class="section">
        <h2>Protocol Distribution</h2>
        <div style="display:flex;gap:24px;flex-wrap:wrap;align-items:flex-start;margin-bottom:16px;">
          {_build_proto_donut_svg(summary.protocol_distribution)}
        </div>
        <table>
            <thead><tr><th>Protocol</th><th>Packet Count</th></tr></thead>
            <tbody>{proto_items}</tbody>
        </table>
    </div>
    """


def _render_dns_section(summary: AnalysisSummary) -> str:
    """Render the DNS analysis section."""
    if not summary.dns_queries:
        return '<div class="section"><h2>DNS Analysis</h2><p>No DNS data available.</p></div>'

    rows = ""
    for q in summary.dns_queries[:50]:
        rows += (
            f"<tr>"
            f"<td>{format_timestamp(q.timestamp)}</td>"
            f"<td><code>{_escape_html(q.src_ip)}</code></td>"
            f"<td><code>{_escape_html(q.query_name)}</code></td>"
            f"<td>{_escape_html(q.query_type)}</td>"
            f"<td>{q.response_code}</td>"
            f"</tr>"
        )

    return f"""
    <div class="section">
        <h2>DNS Analysis ({len(summary.dns_queries)} queries)</h2>
        <table>
            <thead>
                <tr>
                    <th>Time</th><th>Source</th><th>Query Name</th>
                    <th>Type</th><th>Response Code</th>
                </tr>
            </thead>
            <tbody>{rows}</tbody>
        </table>
        {f'<p style="color:var(--text-muted);margin-top:0.5rem;">'
         f'Showing first 50 of {len(summary.dns_queries)} queries</p>'
         if len(summary.dns_queries) > 50 else ''}
    </div>
    """


def _render_http_section(summary: AnalysisSummary) -> str:
    """Render the HTTP requests section."""
    if not summary.http_requests:
        return '<div class="section"><h2>HTTP Requests</h2><p>No HTTP data available.</p></div>'

    rows = ""
    for r in summary.http_requests[:50]:
        rows += (
            f"<tr>"
            f"<td>{format_timestamp(r.timestamp)}</td>"
            f"<td><code>{_escape_html(r.src_ip)}</code></td>"
            f"<td>{_escape_html(r.method)}</td>"
            f"<td><code>{_escape_html(r.host)}</code></td>"
            f"<td><code>{_escape_html(r.path[:60])}</code></td>"
            f"<td>{_escape_html(r.user_agent[:40])}</td>"
            f"</tr>"
        )

    return f"""
    <div class="section">
        <h2>HTTP Requests ({len(summary.http_requests)} total)</h2>
        <table>
            <thead>
                <tr>
                    <th>Time</th><th>Source</th><th>Method</th>
                    <th>Host</th><th>Path</th><th>User-Agent</th>
                </tr>
            </thead>
            <tbody>{rows}</tbody>
        </table>
    </div>
    """


def _render_tls_section(summary: AnalysisSummary) -> str:
    """Render the TLS analysis section."""
    if not summary.tls_handshakes:
        return '<div class="section"><h2>TLS Handshakes</h2><p>No TLS data available.</p></div>'

    rows = ""
    for h in summary.tls_handshakes[:50]:
        self_signed_badge = (
            ' <span style="color:var(--accent-red);font-weight:600;">[SELF-SIGNED]</span>'
            if h.is_self_signed else ""
        )
        rows += (
            f"<tr>"
            f"<td>{format_timestamp(h.timestamp)}</td>"
            f"<td><code>{_escape_html(h.src_ip)}</code></td>"
            f"<td><code>{_escape_html(h.dst_ip)}</code></td>"
            f"<td><code>{_escape_html(h.sni)}</code>{self_signed_badge}</td>"
            f"<td>TLS {_escape_html(h.tls_version)}</td>"
            f"</tr>"
        )

    return f"""
    <div class="section">
        <h2>TLS Handshakes ({len(summary.tls_handshakes)} total)</h2>
        <table>
            <thead>
                <tr>
                    <th>Time</th><th>Source</th><th>Destination</th>
                    <th>SNI</th><th>Version</th>
                </tr>
            </thead>
            <tbody>{rows}</tbody>
        </table>
    </div>
    """


def _render_beacon_section(summary: AnalysisSummary) -> str:
    """Render the beacon detection section."""
    beacons = [b for b in summary.beacon_results if b.is_beacon]

    if not beacons:
        return (
            '<div class="section"><h2>Beacon Detection</h2>'
            '<p style="color:var(--accent-green);">No beaconing patterns detected.</p></div>'
        )

    alerts = ""
    for b in beacons:
        confidence_pct = b.confidence * 100
        color = "#ef4444" if b.confidence > 0.7 else "#f59e0b"
        alerts += f"""
        <div class="alert-box {'critical' if b.confidence > 0.7 else 'medium'}">
            <h3>Potential C2 Beacon</h3>
            <p><code>{_escape_html(b.src_ip)}</code> &rarr;
               <code>{_escape_html(b.dst_ip)}:{b.dst_port}</code></p>
            <p>Interval: <strong>{b.mean_interval:.1f}s</strong> |
               Jitter ratio: <strong>{b.jitter_ratio:.4f}</strong> |
               Connections: <strong>{b.connection_count}</strong></p>
            <p>First seen: {format_timestamp(b.first_seen)} |
               Last seen: {format_timestamp(b.last_seen)}</p>
            <div class="confidence-bar">
                <div class="confidence-fill"
                     style="width:{confidence_pct:.0f}%;background:{color};"></div>
            </div>
            <p style="font-size:0.75rem;color:var(--text-muted);">
                Confidence: {confidence_pct:.1f}%</p>
        </div>
        """

    return f"""
    <div class="section">
        <h2>Beacon Detection ({len(beacons)} beacons found)</h2>
        {alerts}
    </div>
    """


def _render_exfil_section(summary: AnalysisSummary) -> str:
    """Render the exfiltration detection section."""
    if not summary.exfil_indicators:
        return (
            '<div class="section"><h2>Exfiltration Detection</h2>'
            '<p style="color:var(--accent-green);">No exfiltration indicators detected.</p></div>'
        )

    alerts = ""
    for ind in summary.exfil_indicators:
        confidence_pct = ind.confidence * 100
        alerts += f"""
        <div class="alert-box {ind.severity.value}">
            {_severity_badge(ind.severity)}
            <span style="font-weight:600;margin-left:0.5rem;">
                {_escape_html(ind.indicator_type.replace('_', ' ').title())}
            </span>
            <p style="margin-top:0.5rem;">{_escape_html(ind.description)}</p>
            <p style="font-size:0.8rem;color:var(--text-muted);">
                Source: <code>{_escape_html(ind.src_ip)}</code> |
                Target: <code>{_escape_html(ind.dst_ip)}</code> |
                Confidence: {confidence_pct:.0f}%
            </p>
        </div>
        """

    return f"""
    <div class="section">
        <h2>Exfiltration Detection ({len(summary.exfil_indicators)} indicators)</h2>
        {alerts}
    </div>
    """


def _render_timeline_section(
    events: list[TimelineEvent],
    max_events: int = 100,
) -> str:
    """Render the timeline section."""
    if not events:
        return '<div class="section"><h2>Timeline</h2><p>No events.</p></div>'

    # Show alerts first, then recent events
    alert_events = [e for e in events if e.severity in {Severity.HIGH, Severity.CRITICAL}]
    other_events = [e for e in events if e.severity not in {Severity.HIGH, Severity.CRITICAL}]

    display_events = alert_events + other_events[:max_events - len(alert_events)]
    display_events.sort(key=lambda e: e.timestamp)

    items = ""
    for e in display_events[:max_events]:
        items += f"""
        <div class="timeline-event">
            <div class="timeline-time">{format_timestamp(e.timestamp)}</div>
            <div>{_severity_badge(e.severity)}</div>
            <div class="timeline-desc">
                <strong>[{_escape_html(e.event_type.value)}]</strong>
                {_escape_html(e.description)}
            </div>
        </div>
        """

    return f"""
    <div class="section">
        <h2>Event Timeline ({len(events)} total events, showing {min(len(display_events), max_events)})</h2>
        {items}
    </div>
    """


def generate_html_report(
    summary: AnalysisSummary,
    output_path: str | Path | None = None,
) -> str:
    """Generate a dark-themed HTML report from analysis results.

    Args:
        summary: Complete analysis summary with all results.
        output_path: Optional path to write the HTML file.

    Returns:
        The HTML report as a string.
    """
    now = datetime.now(tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    time_range = ""
    if summary.start_time and summary.end_time:
        time_range = (
            f"{format_timestamp(summary.start_time)} -- "
            f"{format_timestamp(summary.end_time)}"
        )

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>PCAP Analysis Report</title>
    <style>{CSS}</style>
</head>
<body>
    <div class="header">
        <h1>Network PCAP Analysis Report</h1>
        <p class="subtitle">Generated: {now}</p>
        {f'<p class="subtitle">Capture period: {time_range}</p>' if time_range else ''}
    </div>

    {_render_connection_summary(summary)}

    <div class="section">
        <h2>Traffic Volume</h2>
        {_build_traffic_timeline_svg(summary.timeline)}
    </div>

    {_render_beacon_section(summary)}
    {_render_exfil_section(summary)}

    <div class="section">
        <h2>Top DNS Queries</h2>
        {_build_dns_top_queries_svg(summary.dns_queries)}
    </div>

    {_render_dns_section(summary)}
    {_render_http_section(summary)}
    {_render_tls_section(summary)}
    {_render_timeline_section(summary.timeline)}

    <div class="footer">
        <p>Network PCAP Analyzer -- Security Analysis Report</p>
        <p>All times in UTC. IP addresses from RFC 5737 test ranges.</p>
    </div>
</body>
</html>"""

    if output_path:
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(html)

    return html
