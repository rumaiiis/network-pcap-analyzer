"""Tests for the HTML report generator."""

from pathlib import Path

from pcap_analyzer.models import (
    AnalysisSummary,
    BeaconResult,
    ExfilIndicator,
    Severity,
)
from pcap_analyzer.reporter import generate_html_report


def test_generate_html_report_basic():
    """Test generating a basic HTML report."""
    summary = AnalysisSummary(
        total_packets=1000,
        unique_src_ips=5,
        unique_dst_ips=10,
        protocol_distribution={"TCP": 800, "UDP": 200},
    )
    html = generate_html_report(summary)
    assert "<!DOCTYPE html>" in html
    assert "PCAP Analysis Report" in html
    assert "1,000" in html  # formatted packet count


def test_generate_html_report_with_beacons():
    """Test report generation with beacon results."""
    summary = AnalysisSummary(
        total_packets=500,
        beacon_results=[
            BeaconResult(
                src_ip="192.0.2.10",
                dst_ip="203.0.113.50",
                dst_port=443,
                connection_count=20,
                mean_interval=60.0,
                std_dev=2.0,
                jitter_ratio=0.033,
                confidence=0.95,
                first_seen=1700000000.0,
                last_seen=1700001200.0,
                is_beacon=True,
            ),
        ],
    )
    html = generate_html_report(summary)
    assert "Beacon" in html
    assert "203.0.113.50" in html


def test_generate_html_report_with_exfil():
    """Test report generation with exfil indicators."""
    summary = AnalysisSummary(
        total_packets=500,
        exfil_indicators=[
            ExfilIndicator(
                indicator_type="large_transfer",
                src_ip="192.0.2.10",
                dst_ip="203.0.113.200",
                severity=Severity.HIGH,
                description="Large outbound transfer: 50MB",
                total_bytes=52_428_800,
                confidence=0.8,
            ),
        ],
    )
    html = generate_html_report(summary)
    assert "Exfiltration" in html
    assert "203.0.113.200" in html


def test_generate_html_report_to_file(tmp_path: Path):
    """Test writing report to file."""
    summary = AnalysisSummary(total_packets=100)
    output = tmp_path / "report.html"
    generate_html_report(summary, output)
    assert output.exists()
    content = output.read_text()
    assert "<!DOCTYPE html>" in content


def test_report_dark_theme():
    """Test that the report uses dark theme CSS."""
    summary = AnalysisSummary(total_packets=100)
    html = generate_html_report(summary)
    assert "--bg-primary: #0f172a" in html
    assert "background: var(--bg-primary)" in html
