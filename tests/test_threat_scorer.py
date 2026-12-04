"""Tests for threat scoring."""

from pcap_analyzer.models import (
    AnalysisSummary,
    BeaconResult,
    ExfilIndicator,
    Severity,
)
from pcap_analyzer.threat_scorer import (
    ThreatAssessment,
    ThreatVerdict,
    _assess_beacons,
    _assess_dns,
    _assess_exfil,
    assess_threats,
    format_assessment,
)


def _make_summary(beacons=None, exfil=None, dns_queries=None, tls=None):
    s = AnalysisSummary()
    s.beacon_results = beacons or []
    s.exfil_indicators = exfil or []
    s.dns_queries = dns_queries or []
    s.tls_handshakes = tls or []
    return s


def test_assess_beacons_none():
    s = _make_summary(beacons=[])
    verdicts = _assess_beacons(s)
    assert verdicts == []


def test_assess_beacons_high_confidence():
    beacon = BeaconResult(
        src_ip="192.168.1.10", dst_ip="198.51.100.1",
        dst_port=443, is_beacon=True, confidence=0.95,
        mean_interval=60.0, std_dev=1.2, jitter_ratio=0.02,
        connection_count=100,
    )
    s = _make_summary(beacons=[beacon])
    verdicts = _assess_beacons(s)
    assert len(verdicts) == 1
    assert verdicts[0].severity == Severity.CRITICAL


def test_assess_beacons_medium_confidence():
    beacon = BeaconResult(
        src_ip="192.168.1.10", dst_ip="198.51.100.2",
        dst_port=8080, is_beacon=True, confidence=0.6,
        mean_interval=120.0, std_dev=12.0, jitter_ratio=0.1,
        connection_count=50,
    )
    s = _make_summary(beacons=[beacon])
    verdicts = _assess_beacons(s)
    assert verdicts[0].severity == Severity.MEDIUM


def test_assess_exfil():
    indicator = ExfilIndicator(
        indicator_type="large_upload",
        description="Large upload to external host",
        severity=Severity.HIGH,
        src_ip="192.168.1.10", dst_ip="198.51.100.5",
        total_bytes=50_000_000,
    )
    s = _make_summary(exfil=[indicator])
    verdicts = _assess_exfil(s)
    assert len(verdicts) == 1
    assert verdicts[0].category == "Data Exfiltration"


def test_assess_threats_clean():
    s = _make_summary()
    assessment = assess_threats(s)
    assert assessment.risk_level == "CLEAN"
    assert assessment.overall_score == 0
    assert any("No significant" in r for r in assessment.recommendations)


def test_assess_threats_critical():
    beacon = BeaconResult(
        src_ip="192.168.1.10", dst_ip="198.51.100.1",
        dst_port=443, is_beacon=True, confidence=0.95,
        mean_interval=60.0, std_dev=0.6, jitter_ratio=0.01,
        connection_count=200,
    )
    exfil = ExfilIndicator(
        indicator_type="large_upload",
        description="Data exfil", severity=Severity.CRITICAL,
        src_ip="192.168.1.10", dst_ip="198.51.100.1",
        total_bytes=100_000_000,
    )
    s = _make_summary(beacons=[beacon], exfil=[exfil])
    assessment = assess_threats(s)
    assert assessment.overall_score >= 40
    assert assessment.critical_count >= 1


def test_assess_threats_recommendations():
    beacon = BeaconResult(
        src_ip="192.168.1.10", dst_ip="198.51.100.1",
        dst_port=443, is_beacon=True, confidence=0.95,
        mean_interval=60.0, std_dev=0.6, jitter_ratio=0.01,
        connection_count=100,
    )
    s = _make_summary(beacons=[beacon])
    assessment = assess_threats(s)
    assert any("isolate" in r.lower() or "investigate" in r.lower()
               for r in assessment.recommendations)


def test_format_assessment():
    assessment = ThreatAssessment(
        overall_score=50, risk_level="HIGH",
        verdicts=[ThreatVerdict(
            category="C2 Beaconing", severity=Severity.CRITICAL,
            score=25, detail="test beacon"
        )],
        recommendations=["Investigate"],
    )
    text = format_assessment(assessment)
    assert "THREAT ASSESSMENT" in text
    assert "HIGH" in text
    assert "C2 Beaconing" in text
