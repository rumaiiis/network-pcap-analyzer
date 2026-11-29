"""DNS traffic analysis -- query extraction, tunneling detection, frequency analysis."""

from __future__ import annotations

import math
from collections import Counter, defaultdict

from pcap_analyzer.models import DNSQuery, Packet, Protocol


# Common/known TLDs that are generally not suspicious
COMMON_TLDS: set[str] = {
    "com", "org", "net", "edu", "gov", "io", "co", "us", "uk", "de",
    "fr", "jp", "au", "ca", "test", "example", "local", "internal",
}

# Unusual TLDs that may warrant additional scrutiny
UNUSUAL_TLDS: set[str] = {
    "top", "xyz", "club", "work", "buzz", "surf", "win", "bid",
    "loan", "racing", "review", "stream", "download", "cricket",
    "science", "party", "gq", "cf", "tk", "ml", "ga",
}


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy of a string.

    Higher entropy indicates more randomness -- a potential sign of
    encoded data (e.g., DNS tunneling).
    """
    if not text:
        return 0.0

    frequency: Counter[str] = Counter(text)
    length = len(text)
    entropy = 0.0

    for count in frequency.values():
        probability = count / length
        if probability > 0:
            entropy -= probability * math.log2(probability)

    return entropy


def extract_dns_queries(
    packets: list[Packet],
    raw_dns: list[dict[str, object]] | None = None,
) -> list[DNSQuery]:
    """Extract DNS queries from packets and/or raw JSON data.

    If raw_dns records are provided (from JSON parsing), those take
    priority since they carry full query/response detail.  Otherwise,
    basic heuristic extraction from UDP port 53 packets is attempted.
    """
    queries: list[DNSQuery] = []

    # Use pre-parsed DNS data if available
    if raw_dns:
        for record in raw_dns:
            queries.append(DNSQuery(
                timestamp=float(record.get("timestamp", 0.0)),  # type: ignore[arg-type]
                src_ip=str(record.get("src_ip", "")),
                query_name=str(record.get("query_name", "")),
                query_type=str(record.get("query_type", "A")),
                response_ips=list(record.get("response_ips", [])),  # type: ignore[arg-type]
                response_code=int(record.get("response_code", 0)),  # type: ignore[arg-type]
                ttl=int(record.get("ttl", 0)),  # type: ignore[arg-type]
            ))
        return queries

    # Heuristic: extract from UDP port 53 packets
    for pkt in packets:
        if pkt.protocol == Protocol.UDP and pkt.dst_port == 53:
            # Attempt minimal DNS query name extraction from payload
            query_name = _extract_dns_name(pkt.payload)
            if query_name:
                queries.append(DNSQuery(
                    timestamp=pkt.timestamp,
                    src_ip=pkt.src_ip,
                    query_name=query_name,
                ))

    return queries


def _extract_dns_name(payload: bytes) -> str:
    """Attempt to extract a DNS query name from raw UDP payload.

    This is a simplified parser for the DNS wire format.
    """
    if len(payload) < 12:
        return ""

    # Skip DNS header (12 bytes)
    offset = 12
    labels: list[str] = []

    while offset < len(payload):
        label_len = payload[offset]
        offset += 1

        if label_len == 0:
            break
        if label_len > 63:
            # Compressed label -- bail out
            break
        if offset + label_len > len(payload):
            break

        try:
            label = payload[offset:offset + label_len].decode("ascii")
            labels.append(label)
        except UnicodeDecodeError:
            break

        offset += label_len

    return ".".join(labels) if labels else ""


def get_tld(domain: str) -> str:
    """Extract top-level domain from a domain name."""
    parts = domain.rstrip(".").split(".")
    return parts[-1] if parts else ""


def get_subdomain_labels(domain: str) -> list[str]:
    """Get subdomain labels (everything except the registered domain)."""
    parts = domain.rstrip(".").split(".")
    if len(parts) <= 2:
        return []
    return parts[:-2]


def find_unusual_tlds(queries: list[DNSQuery]) -> list[DNSQuery]:
    """Find DNS queries for domains with unusual TLDs."""
    return [q for q in queries if get_tld(q.query_name) in UNUSUAL_TLDS]


def compute_subdomain_entropy(domain: str) -> float:
    """Compute entropy of subdomain labels combined."""
    labels = get_subdomain_labels(domain)
    if not labels:
        return 0.0
    combined = ".".join(labels)
    return shannon_entropy(combined)


def query_frequency_analysis(
    queries: list[DNSQuery],
) -> dict[str, int]:
    """Count queries per base domain."""
    domain_counts: Counter[str] = Counter()
    for q in queries:
        parts = q.query_name.rstrip(".").split(".")
        base = ".".join(parts[-2:]) if len(parts) >= 2 else q.query_name
        domain_counts[base] += 1
    return dict(domain_counts.most_common())


def unique_domain_count(queries: list[DNSQuery]) -> int:
    """Count unique queried domain names."""
    return len({q.query_name for q in queries})


def find_high_entropy_domains(
    queries: list[DNSQuery],
    entropy_threshold: float = 3.5,
) -> list[tuple[str, float]]:
    """Find domains whose subdomain labels have high Shannon entropy."""
    results: list[tuple[str, float]] = []
    seen: set[str] = set()

    for q in queries:
        if q.query_name in seen:
            continue
        seen.add(q.query_name)

        ent = compute_subdomain_entropy(q.query_name)
        if ent > entropy_threshold:
            results.append((q.query_name, ent))

    results.sort(key=lambda x: x[1], reverse=True)
    return results


def detect_dns_tunneling(
    queries: list[DNSQuery],
    query_rate_threshold: int = 50,
    entropy_threshold: float = 3.5,
    subdomain_length_threshold: int = 30,
    time_window_seconds: float = 3600.0,
) -> list[dict[str, object]]:
    """Detect potential DNS tunneling activity.

    Flags domains that exhibit:
    - High query rate (>threshold per time window)
    - High average subdomain entropy (>threshold)
    - Long subdomain strings (>threshold chars)
    - TXT record queries (common exfil channel)
    """
    # Group queries by base domain
    domain_queries: defaultdict[str, list[DNSQuery]] = defaultdict(list)
    for q in queries:
        parts = q.query_name.rstrip(".").split(".")
        base = ".".join(parts[-2:]) if len(parts) >= 2 else q.query_name
        domain_queries[base].append(q)

    indicators: list[dict[str, object]] = []

    for base_domain, domain_qs in domain_queries.items():
        if len(domain_qs) < 3:
            continue

        # Compute time window
        timestamps = sorted(q.timestamp for q in domain_qs)
        duration = timestamps[-1] - timestamps[0] if len(timestamps) > 1 else 1.0
        if duration <= 0:
            duration = 1.0

        # Query rate per time window
        rate = len(domain_qs) / (duration / time_window_seconds)

        # Average subdomain entropy
        entropies = [
            compute_subdomain_entropy(q.query_name)
            for q in domain_qs
            if get_subdomain_labels(q.query_name)
        ]
        avg_entropy = sum(entropies) / len(entropies) if entropies else 0.0

        # Average subdomain length
        subdomain_lengths = [
            len(".".join(get_subdomain_labels(q.query_name)))
            for q in domain_qs
            if get_subdomain_labels(q.query_name)
        ]
        avg_subdomain_len = (
            sum(subdomain_lengths) / len(subdomain_lengths)
            if subdomain_lengths
            else 0.0
        )

        # Check for TXT queries
        has_txt = any(q.query_type == "TXT" for q in domain_qs)

        # Scoring
        is_tunneling = (
            rate > query_rate_threshold
            and avg_entropy > entropy_threshold
            and avg_subdomain_len > subdomain_length_threshold
        )

        if is_tunneling or has_txt and rate > query_rate_threshold:
            confidence = 0.0
            if rate > query_rate_threshold:
                confidence += 0.3
            if avg_entropy > entropy_threshold:
                confidence += 0.3
            if avg_subdomain_len > subdomain_length_threshold:
                confidence += 0.2
            if has_txt:
                confidence += 0.2

            indicators.append({
                "domain": base_domain,
                "query_count": len(domain_qs),
                "query_rate_per_hour": round(rate, 2),
                "avg_entropy": round(avg_entropy, 4),
                "avg_subdomain_length": round(avg_subdomain_len, 1),
                "has_txt_queries": has_txt,
                "confidence": min(confidence, 1.0),
                "first_seen": timestamps[0],
                "last_seen": timestamps[-1],
            })

    indicators.sort(key=lambda x: float(x["confidence"]), reverse=True)  # type: ignore[arg-type]
    return indicators


def analyze_dns(
    packets: list[Packet],
    raw_dns: list[dict[str, object]] | None = None,
) -> dict[str, object]:
    """Run full DNS analysis and return results dict."""
    queries = extract_dns_queries(packets, raw_dns)

    return {
        "queries": queries,
        "total_queries": len(queries),
        "unique_domains": unique_domain_count(queries),
        "query_frequency": query_frequency_analysis(queries),
        "unusual_tlds": find_unusual_tlds(queries),
        "high_entropy_domains": find_high_entropy_domains(queries),
        "tunneling_indicators": detect_dns_tunneling(queries),
    }
