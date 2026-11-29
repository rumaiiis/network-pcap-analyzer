"""Tests for HTTP analysis module."""

from pcap_analyzer.http_analyzer import (
    analyze_http,
    detect_large_posts,
    detect_malicious_uris,
    detect_suspicious_user_agents,
    extract_http_requests,
    method_distribution,
    top_hosts,
)
from pcap_analyzer.models import HTTPRequest


def test_extract_http_requests_from_raw():
    """Test extracting HTTP requests from raw JSON data."""
    raw = [
        {
            "timestamp": 1700000000.0,
            "src_ip": "192.0.2.10",
            "dst_ip": "198.51.100.10",
            "method": "GET",
            "host": "www.example.test",
            "path": "/index.html",
            "user_agent": "TestBrowser/1.0",
        },
    ]
    requests = extract_http_requests([], raw)
    assert len(requests) == 1
    assert requests[0].method == "GET"
    assert requests[0].host == "www.example.test"


def test_detect_suspicious_user_agents(sample_http_requests):
    """Test detection of suspicious user agent strings."""
    results = detect_suspicious_user_agents(sample_http_requests)
    assert len(results) >= 2  # python-requests and curl
    agents = [pattern for _, pattern in results]
    assert "python-requests" in agents
    assert "curl" in agents


def test_detect_malicious_uris(sample_http_requests):
    """Test detection of malicious URI patterns."""
    results = detect_malicious_uris(sample_http_requests)
    assert len(results) >= 1
    # The path traversal should be detected
    paths = [req.path for req, _ in results]
    assert any("etc/passwd" in p for p in paths)


def test_detect_large_posts():
    """Test detection of large POST requests."""
    requests = [
        HTTPRequest(
            timestamp=1700000000.0,
            src_ip="192.0.2.10",
            dst_ip="198.51.100.10",
            method="POST",
            host="www.example.test",
            path="/upload",
            content_length=2_000_000,
        ),
        HTTPRequest(
            timestamp=1700000001.0,
            src_ip="192.0.2.10",
            dst_ip="198.51.100.10",
            method="POST",
            host="www.example.test",
            path="/api",
            content_length=500,
        ),
    ]
    results = detect_large_posts(requests, threshold=1_000_000)
    assert len(results) == 1
    assert results[0].path == "/upload"


def test_method_distribution(sample_http_requests):
    """Test HTTP method distribution counting."""
    dist = method_distribution(sample_http_requests)
    assert dist["GET"] == 2
    assert dist["POST"] == 1


def test_top_hosts(sample_http_requests):
    """Test top hosts ranking."""
    result = top_hosts(sample_http_requests, n=5)
    assert len(result) > 0
    # www.example.test should be most common
    hosts = [h for h, _ in result]
    assert "www.example.test" in hosts


def test_analyze_http_full():
    """Test full HTTP analysis pipeline."""
    raw = [
        {
            "timestamp": 1700000000.0,
            "src_ip": "192.0.2.10",
            "dst_ip": "198.51.100.10",
            "method": "GET",
            "host": "www.example.test",
            "path": "/",
            "user_agent": "Mozilla/5.0",
        },
    ]
    results = analyze_http([], raw)
    assert results["total_requests"] == 1
    assert isinstance(results["method_distribution"], dict)
