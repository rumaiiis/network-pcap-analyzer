"""Shared test fixtures for the PCAP analyzer test suite."""

from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest

from pcap_analyzer.models import (
    BeaconResult,
    DNSQuery,
    EventType,
    ExfilIndicator,
    HTTPRequest,
    Packet,
    Protocol,
    Severity,
    TLSHandshake,
    TimelineEvent,
)
from pcap_analyzer.sample_data import generate_synthetic_capture


@pytest.fixture
def sample_packets() -> list[Packet]:
    """Create a small set of sample packets for testing."""
    base_time = 1700000000.0
    return [
        Packet(
            timestamp=base_time,
            src_ip="192.0.2.10",
            dst_ip="198.51.100.10",
            src_port=54321,
            dst_port=80,
            protocol=Protocol.TCP,
            length=500,
        ),
        Packet(
            timestamp=base_time + 1.0,
            src_ip="192.0.2.10",
            dst_ip="192.0.2.100",
            src_port=55000,
            dst_port=53,
            protocol=Protocol.UDP,
            length=80,
        ),
        Packet(
            timestamp=base_time + 2.0,
            src_ip="192.0.2.10",
            dst_ip="198.51.100.20",
            src_port=55100,
            dst_port=443,
            protocol=Protocol.TCP,
            length=1200,
        ),
        Packet(
            timestamp=base_time + 3.0,
            src_ip="192.0.2.11",
            dst_ip="203.0.113.50",
            src_port=55200,
            dst_port=443,
            protocol=Protocol.TCP,
            length=200,
        ),
    ]


@pytest.fixture
def beacon_packets() -> list[Packet]:
    """Create packets with a clear beaconing pattern."""
    base_time = 1700000000.0
    packets = []
    # Regular beacon every 60 seconds with minimal jitter
    for i in range(20):
        packets.append(Packet(
            timestamp=base_time + (i * 60.0) + (0.5 if i % 2 else -0.5),
            src_ip="192.0.2.10",
            dst_ip="203.0.113.50",
            src_port=50000 + i,
            dst_port=443,
            protocol=Protocol.TCP,
            length=150,
        ))
    # Add some noise
    for i in range(5):
        packets.append(Packet(
            timestamp=base_time + (i * 300.0),
            src_ip="192.0.2.11",
            dst_ip="198.51.100.10",
            src_port=51000 + i,
            dst_port=80,
            protocol=Protocol.TCP,
            length=1000,
        ))
    return packets


@pytest.fixture
def sample_dns_queries() -> list[DNSQuery]:
    """Create sample DNS queries for testing."""
    base_time = 1700000000.0
    return [
        DNSQuery(
            timestamp=base_time,
            src_ip="192.0.2.10",
            query_name="www.example.test",
            query_type="A",
            response_ips=["198.51.100.10"],
        ),
        DNSQuery(
            timestamp=base_time + 1.0,
            src_ip="192.0.2.10",
            query_name="mail.example.test",
            query_type="A",
            response_ips=["198.51.100.30"],
        ),
        DNSQuery(
            timestamp=base_time + 2.0,
            src_ip="192.0.2.11",
            query_name="api.service.test",
            query_type="AAAA",
        ),
    ]


@pytest.fixture
def tunneling_dns_queries() -> list[DNSQuery]:
    """Create DNS queries that exhibit tunneling patterns."""
    base_time = 1700000000.0
    queries = []
    for i in range(100):
        subdomain = f"a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u{i:03d}"
        queries.append(DNSQuery(
            timestamp=base_time + (i * 10.0),
            src_ip="192.0.2.11",
            query_name=f"{subdomain}.data.exfil.test",
            query_type="TXT" if i % 3 == 0 else "A",
        ))
    return queries


@pytest.fixture
def sample_http_requests() -> list[HTTPRequest]:
    """Create sample HTTP requests for testing."""
    base_time = 1700000000.0
    return [
        HTTPRequest(
            timestamp=base_time,
            src_ip="192.0.2.10",
            dst_ip="198.51.100.10",
            method="GET",
            host="www.example.test",
            path="/index.html",
            user_agent="Mozilla/5.0 TestBrowser/1.0",
        ),
        HTTPRequest(
            timestamp=base_time + 1.0,
            src_ip="192.0.2.10",
            dst_ip="198.51.100.10",
            method="POST",
            host="www.example.test",
            path="/api/data",
            user_agent="python-requests/2.28.0",
            content_length=5000,
        ),
        HTTPRequest(
            timestamp=base_time + 2.0,
            src_ip="203.0.113.50",
            dst_ip="192.0.2.20",
            method="GET",
            host="192.0.2.20",
            path="/../../etc/passwd",
            user_agent="curl/7.88.0",
        ),
    ]


@pytest.fixture
def sample_tls_handshakes() -> list[TLSHandshake]:
    """Create sample TLS handshakes for testing."""
    base_time = 1700000000.0
    return [
        TLSHandshake(
            timestamp=base_time,
            src_ip="192.0.2.10",
            dst_ip="198.51.100.10",
            sni="www.example.test",
            tls_version="1.3",
        ),
        TLSHandshake(
            timestamp=base_time + 1.0,
            src_ip="192.0.2.10",
            dst_ip="203.0.113.50",
            sni="c2.malware.test",
            tls_version="1.2",
            is_self_signed=True,
        ),
        TLSHandshake(
            timestamp=base_time + 2.0,
            src_ip="192.0.2.11",
            dst_ip="198.51.100.20",
            sni="cdn.example.test",
            tls_version="1.0",
        ),
    ]


@pytest.fixture
def synthetic_capture_path(tmp_path: Path) -> Path:
    """Generate a synthetic capture file and return its path."""
    output = tmp_path / "test_capture.json"
    data = generate_synthetic_capture(base_time=1700000000.0, seed=42)
    with open(output, "w") as f:
        json.dump(data, f)
    return output


@pytest.fixture
def minimal_json_capture(tmp_path: Path) -> Path:
    """Create a minimal JSON capture file for testing."""
    data = {
        "packets": [
            {
                "timestamp": 1700000000.0,
                "src_ip": "192.0.2.10",
                "dst_ip": "198.51.100.10",
                "src_port": 54321,
                "dst_port": 80,
                "protocol": "TCP",
                "length": 500,
            },
        ],
        "dns_queries": [
            {
                "timestamp": 1700000000.0,
                "src_ip": "192.0.2.10",
                "query_name": "www.example.test",
                "query_type": "A",
                "response_ips": ["198.51.100.10"],
                "response_code": 0,
                "ttl": 300,
            },
        ],
        "http_requests": [
            {
                "timestamp": 1700000001.0,
                "src_ip": "192.0.2.10",
                "dst_ip": "198.51.100.10",
                "method": "GET",
                "host": "www.example.test",
                "path": "/",
                "user_agent": "TestBrowser/1.0",
                "content_length": 0,
                "status_code": 200,
                "response_size": 5000,
            },
        ],
        "tls_handshakes": [
            {
                "timestamp": 1700000002.0,
                "src_ip": "192.0.2.10",
                "dst_ip": "198.51.100.20",
                "sni": "cdn.example.test",
                "tls_version": "1.3",
                "cipher_suites": ["TLS_AES_256_GCM_SHA384"],
                "is_self_signed": False,
            },
        ],
    }
    output = tmp_path / "minimal.json"
    with open(output, "w") as f:
        json.dump(data, f)
    return output


@pytest.fixture
def sample_pcap_file(tmp_path: Path) -> Path:
    """Create a minimal valid PCAP file for testing the binary parser."""
    output = tmp_path / "test.pcap"

    with open(output, "wb") as f:
        # Global header (little-endian)
        f.write(struct.pack(
            "<IHHiIII",
            0xA1B2C3D4,  # magic
            2, 4,         # version 2.4
            0,            # thiszone
            0,            # sigfigs
            65535,        # snaplen
            1,            # Ethernet
        ))

        # Build an Ethernet + IP + TCP packet
        # TCP header (20 bytes, no options)
        tcp_src_port = 54321
        tcp_dst_port = 80
        tcp_header = struct.pack(
            "!HHIIBBHHH",
            tcp_src_port,  # src port
            tcp_dst_port,  # dst port
            0,             # seq
            0,             # ack
            (5 << 4),      # data offset (5 * 4 = 20 bytes)
            0x02,          # flags: SYN
            65535,         # window
            0,             # checksum
            0,             # urgent pointer
        )

        # IP header (20 bytes)
        ip_total_length = 20 + len(tcp_header)
        ip_header = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,              # version=4, IHL=5
            0,                 # DSCP/ECN
            ip_total_length,   # total length
            0,                 # identification
            0,                 # flags/fragment offset
            64,                # TTL
            6,                 # protocol (TCP)
            0,                 # checksum (0 for test)
            bytes([192, 0, 2, 10]),    # src IP
            bytes([198, 51, 100, 10]), # dst IP
        )

        # Ethernet header (14 bytes)
        eth_header = (
            b"\x00" * 6     # dst MAC
            + b"\x00" * 6   # src MAC
            + struct.pack("!H", 0x0800)  # EtherType: IPv4
        )

        packet_data = eth_header + ip_header + tcp_header
        incl_len = len(packet_data)

        # Packet record header
        f.write(struct.pack(
            "<IIII",
            1700000000,  # ts_sec
            0,           # ts_usec
            incl_len,    # incl_len
            incl_len,    # orig_len
        ))
        f.write(packet_data)

    return output
