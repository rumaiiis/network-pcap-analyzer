"""Tests for IOC extraction from packet data."""

from pcap_analyzer.ioc_extractor import (
    ExtractedIOC,
    IOCReport,
    _ip_to_int,
    _is_private,
    extract_domains,
    extract_from_payloads,
    extract_ips,
    format_ioc_report,
)
from pcap_analyzer.models import DNSQuery, Packet


def _make_packet(src_ip="192.168.1.10", dst_ip="198.51.100.1",
                 timestamp=1000.0, payload=None):
    return Packet(
        src_ip=src_ip, dst_ip=dst_ip,
        src_port=12345, dst_port=443,
        protocol="TCP", timestamp=timestamp,
        length=100, payload=payload,
    )


def test_ip_to_int():
    assert _ip_to_int("192.168.1.1") == 0xC0A80101
    assert _ip_to_int("10.0.0.1") == 0x0A000001


def test_ip_to_int_invalid():
    assert _ip_to_int("not.an.ip") == 0


def test_is_private_true():
    assert _is_private("10.0.0.1")
    assert _is_private("192.168.1.1")
    assert _is_private("172.16.0.1")
    assert _is_private("127.0.0.1")


def test_is_private_false():
    assert not _is_private("198.51.100.1")
    assert not _is_private("203.0.113.1")


def test_extract_ips_excludes_private():
    packets = [
        _make_packet(src_ip="192.168.1.10", dst_ip="198.51.100.1"),
        _make_packet(src_ip="192.168.1.10", dst_ip="203.0.113.5"),
    ]
    result = extract_ips(packets, include_private=False)
    values = [ioc.value for ioc in result]
    assert "198.51.100.1" in values
    assert "192.168.1.10" not in values


def test_extract_ips_includes_private():
    packets = [_make_packet(src_ip="10.0.0.1", dst_ip="198.51.100.1")]
    result = extract_ips(packets, include_private=True)
    values = [ioc.value for ioc in result]
    assert "10.0.0.1" in values


def test_extract_ips_counts():
    packets = [
        _make_packet(dst_ip="198.51.100.1", timestamp=1000.0),
        _make_packet(dst_ip="198.51.100.1", timestamp=2000.0),
        _make_packet(dst_ip="198.51.100.1", timestamp=3000.0),
    ]
    result = extract_ips(packets)
    ip_ioc = [i for i in result if i.value == "198.51.100.1"][0]
    assert ip_ioc.count >= 3


def test_extract_domains():
    queries = [
        DNSQuery(query_name="evil.test.", src_ip="192.168.1.10",
                 dst_ip="198.51.100.53", query_type="A", timestamp=1000.0),
        DNSQuery(query_name="evil.test.", src_ip="192.168.1.10",
                 dst_ip="198.51.100.53", query_type="A", timestamp=2000.0),
        DNSQuery(query_name="c2.bad.test.", src_ip="192.168.1.10",
                 dst_ip="198.51.100.53", query_type="A", timestamp=3000.0),
    ]
    result = extract_domains(queries)
    assert len(result) == 2
    evil = [d for d in result if d.value == "evil.test"][0]
    assert evil.count == 2


def test_extract_domains_skips_localhost():
    queries = [
        DNSQuery(query_name="localhost", src_ip="127.0.0.1",
                 dst_ip="127.0.0.1", query_type="A", timestamp=1000.0),
    ]
    result = extract_domains(queries)
    assert len(result) == 0


def test_extract_from_payloads_urls():
    payload = b"GET http://c2.evil.test/beacon HTTP/1.1\r\nHost: c2.evil.test\r\n"
    packets = [_make_packet(payload=payload)]
    urls, _, _ = extract_from_payloads(packets)
    assert any("c2.evil.test" in u.value for u in urls)


def test_extract_from_payloads_hashes():
    sha256 = "a" * 64
    payload = f"hash={sha256}".encode()
    packets = [_make_packet(payload=payload)]
    _, _, hashes = extract_from_payloads(packets)
    assert any(h.value == sha256 for h in hashes)


def test_extract_from_payloads_empty():
    packets = [_make_packet(payload=None)]
    urls, paths, hashes = extract_from_payloads(packets)
    assert urls == [] and paths == [] and hashes == []


def test_ioc_report_all_iocs():
    report = IOCReport(
        unique_ips=[ExtractedIOC(ioc_type="ipv4", value="198.51.100.1")],
        domains=[ExtractedIOC(ioc_type="domain", value="evil.test")],
    )
    assert len(report.all_iocs) == 2


def test_format_ioc_report():
    report = IOCReport(
        total_iocs=2,
        unique_ips=[ExtractedIOC(ioc_type="ipv4", value="198.51.100.1", count=5)],
        domains=[ExtractedIOC(ioc_type="domain", value="evil.test", count=3)],
    )
    text = format_ioc_report(report)
    assert "IOC EXTRACTION" in text
    assert "198.51.100.1" in text
