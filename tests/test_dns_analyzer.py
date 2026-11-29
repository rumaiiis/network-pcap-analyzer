"""Tests for DNS analysis module."""

from pcap_analyzer.dns_analyzer import (
    analyze_dns,
    compute_subdomain_entropy,
    detect_dns_tunneling,
    extract_dns_queries,
    find_high_entropy_domains,
    find_unusual_tlds,
    get_subdomain_labels,
    get_tld,
    query_frequency_analysis,
    shannon_entropy,
    unique_domain_count,
)
from pcap_analyzer.models import DNSQuery, Packet, Protocol


def test_shannon_entropy_empty():
    """Test entropy of empty string is 0."""
    assert shannon_entropy("") == 0.0


def test_shannon_entropy_uniform():
    """Test entropy of a string with all unique characters."""
    # 'abcd' has 4 chars each appearing once: entropy = log2(4) = 2.0
    result = shannon_entropy("abcd")
    assert abs(result - 2.0) < 0.01


def test_shannon_entropy_single_char():
    """Test entropy of a repeated single character is 0."""
    assert shannon_entropy("aaaa") == 0.0


def test_shannon_entropy_high():
    """Test that random-looking strings have high entropy."""
    result = shannon_entropy("a1b2c3d4e5f6g7h8i9j0")
    assert result > 3.0


def test_get_tld():
    """Test extracting TLD from domain name."""
    assert get_tld("www.example.test") == "test"
    assert get_tld("mail.example.test.") == "test"
    assert get_tld("example.com") == "com"


def test_get_subdomain_labels():
    """Test extracting subdomain labels."""
    assert get_subdomain_labels("www.example.test") == ["www"]
    assert get_subdomain_labels("sub.domain.example.test") == ["sub", "domain"]
    assert get_subdomain_labels("example.test") == []


def test_compute_subdomain_entropy():
    """Test computing entropy of subdomain portion."""
    # Short subdomain with low entropy
    low = compute_subdomain_entropy("www.example.test")
    # Long random subdomain with high entropy
    high = compute_subdomain_entropy(
        "a1b2c3d4e5f6g7h8i9j0k1l2.data.exfil.test"
    )
    assert high > low


def test_extract_dns_queries_from_raw(sample_dns_queries):
    """Test extracting DNS queries from raw JSON data."""
    raw = [
        {
            "timestamp": 1700000000.0,
            "src_ip": "192.0.2.10",
            "query_name": "www.example.test",
            "query_type": "A",
            "response_ips": ["198.51.100.10"],
        },
    ]
    queries = extract_dns_queries([], raw)
    assert len(queries) == 1
    assert queries[0].query_name == "www.example.test"


def test_query_frequency_analysis(sample_dns_queries):
    """Test query frequency counting."""
    freq = query_frequency_analysis(sample_dns_queries)
    assert "example.test" in freq
    assert freq["example.test"] == 2  # www.example.test + mail.example.test


def test_unique_domain_count(sample_dns_queries):
    """Test unique domain counting."""
    count = unique_domain_count(sample_dns_queries)
    assert count == 3


def test_find_high_entropy_domains(tunneling_dns_queries):
    """Test finding high entropy domains."""
    results = find_high_entropy_domains(tunneling_dns_queries)
    assert len(results) > 0
    # All should be high entropy
    for domain, entropy in results:
        assert entropy > 3.5


def test_detect_dns_tunneling(tunneling_dns_queries):
    """Test DNS tunneling detection with synthetic tunneling data."""
    indicators = detect_dns_tunneling(tunneling_dns_queries)
    assert len(indicators) > 0
    # Should detect the exfil.test domain
    domains = [ind["domain"] for ind in indicators]
    assert "exfil.test" in domains


def test_detect_dns_tunneling_normal_traffic(sample_dns_queries):
    """Test that normal DNS traffic does not trigger tunneling alerts."""
    indicators = detect_dns_tunneling(sample_dns_queries)
    assert len(indicators) == 0


def test_analyze_dns_full(sample_dns_queries):
    """Test full DNS analysis pipeline."""
    raw = [
        {
            "timestamp": q.timestamp,
            "src_ip": q.src_ip,
            "query_name": q.query_name,
            "query_type": q.query_type,
        }
        for q in sample_dns_queries
    ]
    results = analyze_dns([], raw)
    assert results["total_queries"] == 3
    assert results["unique_domains"] == 3
    assert isinstance(results["query_frequency"], dict)
