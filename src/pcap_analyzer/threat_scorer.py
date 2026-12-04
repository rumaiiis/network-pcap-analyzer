"""Threat scoring -- aggregates findings from all detection modules into a risk score."""

from __future__ import annotations

from dataclasses import dataclass, field

from pcap_analyzer.models import AnalysisSummary, Severity


@dataclass
class ThreatVerdict:
    category: str
    severity: Severity
    score: float
    detail: str


@dataclass
class ThreatAssessment:
    overall_score: float = 0.0
    risk_level: str = "LOW"
    verdicts: list[ThreatVerdict] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)

    @property
    def critical_count(self) -> int:
        return sum(1 for v in self.verdicts if v.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for v in self.verdicts if v.severity == Severity.HIGH)


SEVERITY_SCORES = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 15,
    Severity.MEDIUM: 8,
    Severity.LOW: 3,
    Severity.INFO: 1,
}


def _assess_beacons(summary: AnalysisSummary) -> list[ThreatVerdict]:
    verdicts = []
    beacons = [b for b in summary.beacon_results if b.is_beacon]
    if not beacons:
        return verdicts

    for b in beacons:
        if b.confidence >= 0.9:
            sev = Severity.CRITICAL
        elif b.confidence >= 0.7:
            sev = Severity.HIGH
        else:
            sev = Severity.MEDIUM

        verdicts.append(ThreatVerdict(
            category="C2 Beaconing",
            severity=sev,
            score=SEVERITY_SCORES[sev],
            detail=(
                f"{b.src_ip} -> {b.dst_ip}:{b.dst_port} "
                f"interval={b.mean_interval:.1f}s jitter={b.jitter_ratio:.4f} "
                f"confidence={b.confidence:.0%}"
            ),
        ))
    return verdicts


def _assess_exfil(summary: AnalysisSummary) -> list[ThreatVerdict]:
    verdicts = []
    for ind in summary.exfil_indicators:
        sev_map = {"critical": Severity.CRITICAL, "high": Severity.HIGH,
                    "medium": Severity.MEDIUM, "low": Severity.LOW}
        sev = sev_map.get(ind.severity.value, Severity.MEDIUM)
        verdicts.append(ThreatVerdict(
            category="Data Exfiltration",
            severity=sev,
            score=SEVERITY_SCORES[sev],
            detail=ind.description,
        ))
    return verdicts


def _assess_dns(summary: AnalysisSummary) -> list[ThreatVerdict]:
    verdicts = []
    high_ent_count = sum(
        1 for q in summary.dns_queries
        if hasattr(q, "query_name") and len(q.query_name) > 50
    )
    if high_ent_count > 10:
        verdicts.append(ThreatVerdict(
            category="DNS Anomaly",
            severity=Severity.HIGH,
            score=SEVERITY_SCORES[Severity.HIGH],
            detail=f"{high_ent_count} queries with abnormally long domain names",
        ))
    return verdicts


def _assess_tls(summary: AnalysisSummary) -> list[ThreatVerdict]:
    verdicts = []
    for hs in summary.tls_handshakes:
        if hasattr(hs, "tls_version") and hs.tls_version in ("1.0", "1.1"):
            verdicts.append(ThreatVerdict(
                category="Weak TLS",
                severity=Severity.MEDIUM,
                score=SEVERITY_SCORES[Severity.MEDIUM],
                detail=f"TLS {hs.tls_version}: {hs.src_ip} -> {hs.dst_ip} SNI={getattr(hs, 'sni', 'unknown')}",
            ))
        if hasattr(hs, "self_signed") and hs.self_signed:
            verdicts.append(ThreatVerdict(
                category="Self-signed Certificate",
                severity=Severity.MEDIUM,
                score=SEVERITY_SCORES[Severity.MEDIUM],
                detail=f"{hs.src_ip} -> {hs.dst_ip} SNI={getattr(hs, 'sni', 'unknown')}",
            ))
    return verdicts


def assess_threats(summary: AnalysisSummary) -> ThreatAssessment:
    assessment = ThreatAssessment()

    assessment.verdicts.extend(_assess_beacons(summary))
    assessment.verdicts.extend(_assess_exfil(summary))
    assessment.verdicts.extend(_assess_dns(summary))
    assessment.verdicts.extend(_assess_tls(summary))

    assessment.overall_score = sum(v.score for v in assessment.verdicts)

    if assessment.overall_score >= 80:
        assessment.risk_level = "CRITICAL"
    elif assessment.overall_score >= 40:
        assessment.risk_level = "HIGH"
    elif assessment.overall_score >= 15:
        assessment.risk_level = "MODERATE"
    elif assessment.overall_score >= 5:
        assessment.risk_level = "LOW"
    else:
        assessment.risk_level = "CLEAN"

    if assessment.critical_count > 0:
        assessment.recommendations.append("Isolate affected hosts immediately and investigate C2 activity")
    if assessment.high_count > 0:
        assessment.recommendations.append("Review flagged connections and block suspicious destinations")
    if any(v.category == "Data Exfiltration" for v in assessment.verdicts):
        assessment.recommendations.append("Check data loss prevention logs for confirmed transfers")
    if any(v.category == "Weak TLS" for v in assessment.verdicts):
        assessment.recommendations.append("Enforce TLS 1.2+ minimum across all endpoints")
    if not assessment.verdicts:
        assessment.recommendations.append("No significant threats detected in this capture")

    assessment.verdicts.sort(key=lambda v: SEVERITY_SCORES.get(v.severity, 0), reverse=True)
    return assessment


def format_assessment(assessment: ThreatAssessment) -> str:
    lines = [
        "=" * 60,
        "  THREAT ASSESSMENT",
        "=" * 60,
        f"  Risk Level: {assessment.risk_level} (score: {assessment.overall_score:.0f})",
        f"  Critical: {assessment.critical_count} | High: {assessment.high_count}",
        "",
    ]

    if assessment.verdicts:
        lines.append("  Findings:")
        for v in assessment.verdicts:
            lines.append(f"    [{v.severity.value.upper():8s}] {v.category}")
            lines.append(f"             {v.detail}")
        lines.append("")

    lines.append("  Recommendations:")
    for rec in assessment.recommendations:
        lines.append(f"    - {rec}")

    lines.append("=" * 60)
    return "\n".join(lines)
