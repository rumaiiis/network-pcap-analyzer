"""Tests for the CLI module."""

import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from pcap_analyzer.cli import build_parser, main


def test_build_parser():
    """Test that the argument parser is built correctly."""
    parser = build_parser()
    assert parser.prog == "pcap-analyzer"


def test_parser_subcommands():
    """Test all subcommands are registered."""
    parser = build_parser()
    # Test that parsing each subcommand works
    for cmd in ["analyze", "dns", "http", "tls", "beacon", "exfil", "report", "generate"]:
        if cmd == "generate":
            args = parser.parse_args([cmd])
        else:
            args = parser.parse_args([cmd, "test.json"])
        assert args.command == cmd


def test_analyze_subcommand(synthetic_capture_path: Path, capsys):
    """Test the analyze subcommand."""
    parser = build_parser()
    args = parser.parse_args(["analyze", str(synthetic_capture_path)])
    args.func(args)
    captured = capsys.readouterr()
    assert "PCAP Analysis Summary" in captured.out
    assert "Total packets" in captured.out


def test_dns_subcommand(synthetic_capture_path: Path, capsys):
    """Test the dns subcommand."""
    parser = build_parser()
    args = parser.parse_args(["dns", str(synthetic_capture_path)])
    args.func(args)
    captured = capsys.readouterr()
    assert "DNS Analysis" in captured.out


def test_http_subcommand(synthetic_capture_path: Path, capsys):
    """Test the http subcommand."""
    parser = build_parser()
    args = parser.parse_args(["http", str(synthetic_capture_path)])
    args.func(args)
    captured = capsys.readouterr()
    assert "HTTP Analysis" in captured.out


def test_tls_subcommand(synthetic_capture_path: Path, capsys):
    """Test the tls subcommand."""
    parser = build_parser()
    args = parser.parse_args(["tls", str(synthetic_capture_path)])
    args.func(args)
    captured = capsys.readouterr()
    assert "TLS Analysis" in captured.out


def test_beacon_subcommand(synthetic_capture_path: Path, capsys):
    """Test the beacon subcommand."""
    parser = build_parser()
    args = parser.parse_args(["beacon", str(synthetic_capture_path)])
    args.func(args)
    captured = capsys.readouterr()
    assert "Beacon Detection" in captured.out


def test_exfil_subcommand(synthetic_capture_path: Path, capsys):
    """Test the exfil subcommand."""
    parser = build_parser()
    args = parser.parse_args(["exfil", str(synthetic_capture_path)])
    args.func(args)
    captured = capsys.readouterr()
    assert "Exfiltration Detection" in captured.out


def test_report_subcommand(synthetic_capture_path: Path, tmp_path: Path, capsys):
    """Test the report subcommand."""
    output = tmp_path / "test_report.html"
    parser = build_parser()
    args = parser.parse_args([
        "report", str(synthetic_capture_path), "-o", str(output),
    ])
    args.func(args)
    assert output.exists()
    content = output.read_text()
    assert "<!DOCTYPE html>" in content


def test_generate_subcommand(tmp_path: Path, capsys):
    """Test the generate subcommand."""
    output = tmp_path / "gen_capture.json"
    parser = build_parser()
    args = parser.parse_args(["generate", "-o", str(output)])
    args.func(args)
    assert output.exists()


def test_main_no_args(capsys):
    """Test main with no arguments shows help."""
    with patch("sys.argv", ["pcap-analyzer"]):
        with pytest.raises(SystemExit) as exc_info:
            main()
        assert exc_info.value.code == 0


def test_version(capsys):
    """Test --version flag."""
    with patch("sys.argv", ["pcap-analyzer", "--version"]):
        with pytest.raises(SystemExit) as exc_info:
            main()
        assert exc_info.value.code == 0
