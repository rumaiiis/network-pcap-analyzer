"""Tests for the PCAP/JSON parser."""

from pathlib import Path

import pytest

from pcap_analyzer.models import Protocol
from pcap_analyzer.parser import (
    auto_parse,
    parse_json_packets,
    parse_pcap_file,
    load_json_dns_queries,
    load_json_http_requests,
    load_json_tls_handshakes,
)


def test_parse_json_packets(minimal_json_capture: Path):
    """Test parsing packets from a JSON file."""
    packets = parse_json_packets(minimal_json_capture)
    assert len(packets) == 1
    assert packets[0].src_ip == "192.0.2.10"
    assert packets[0].dst_ip == "198.51.100.10"
    assert packets[0].dst_port == 80
    assert packets[0].protocol == Protocol.TCP


def test_load_json_dns_queries(minimal_json_capture: Path):
    """Test loading DNS queries from JSON."""
    queries = load_json_dns_queries(minimal_json_capture)
    assert len(queries) == 1
    assert queries[0]["query_name"] == "www.example.test"


def test_load_json_http_requests(minimal_json_capture: Path):
    """Test loading HTTP requests from JSON."""
    requests = load_json_http_requests(minimal_json_capture)
    assert len(requests) == 1
    assert requests[0]["method"] == "GET"


def test_load_json_tls_handshakes(minimal_json_capture: Path):
    """Test loading TLS handshakes from JSON."""
    handshakes = load_json_tls_handshakes(minimal_json_capture)
    assert len(handshakes) == 1
    assert handshakes[0]["sni"] == "cdn.example.test"


def test_auto_parse_json(minimal_json_capture: Path):
    """Test auto-detection of JSON format."""
    packets, dns_raw, http_raw, tls_raw = auto_parse(minimal_json_capture)
    assert len(packets) == 1
    assert len(dns_raw) == 1
    assert len(http_raw) == 1
    assert len(tls_raw) == 1


def test_parse_pcap_file(sample_pcap_file: Path):
    """Test parsing a binary PCAP file."""
    packets = parse_pcap_file(sample_pcap_file)
    assert len(packets) == 1
    pkt = packets[0]
    assert pkt.src_ip == "192.0.2.10"
    assert pkt.dst_ip == "198.51.100.10"
    assert pkt.src_port == 54321
    assert pkt.dst_port == 80
    assert pkt.protocol == Protocol.TCP


def test_auto_parse_pcap(sample_pcap_file: Path):
    """Test auto-detection of PCAP format."""
    packets, dns_raw, http_raw, tls_raw = auto_parse(sample_pcap_file)
    assert len(packets) == 1
    assert dns_raw == []
    assert http_raw == []
    assert tls_raw == []


def test_parse_invalid_file(tmp_path: Path):
    """Test parsing an invalid file raises ValueError."""
    invalid = tmp_path / "invalid.bin"
    invalid.write_bytes(b"\x00" * 24 + b"not a pcap file at all")
    with pytest.raises(ValueError, match="Invalid PCAP magic number"):
        parse_pcap_file(invalid)


def test_auto_parse_invalid(tmp_path: Path):
    """Test auto_parse with an invalid non-JSON/non-PCAP file."""
    invalid = tmp_path / "invalid.bin"
    invalid.write_bytes(b"garbage data here")
    with pytest.raises(ValueError, match="Could not parse"):
        auto_parse(invalid)


def test_parse_json_with_payload_hex(tmp_path: Path):
    """Test JSON parsing with hex-encoded payload."""
    import json
    data = {
        "packets": [{
            "timestamp": 1700000000.0,
            "src_ip": "192.0.2.10",
            "dst_ip": "198.51.100.10",
            "src_port": 54321,
            "dst_port": 80,
            "protocol": "TCP",
            "length": 100,
            "payload_hex": "48454c4c4f",
        }],
        "dns_queries": [],
        "http_requests": [],
        "tls_handshakes": [],
    }
    path = tmp_path / "hex_payload.json"
    with open(path, "w") as f:
        json.dump(data, f)

    packets = parse_json_packets(path)
    assert packets[0].payload == b"HELLO"


def test_synthetic_capture_parse(synthetic_capture_path: Path):
    """Test parsing the full synthetic capture."""
    packets, dns_raw, http_raw, tls_raw = auto_parse(synthetic_capture_path)
    assert len(packets) > 100
    assert len(dns_raw) > 10
    assert len(http_raw) > 5
    assert len(tls_raw) > 5
