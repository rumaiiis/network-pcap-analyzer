"""Generate synthetic network data for demonstration and testing.

All IPs use RFC 5737 test ranges:
  - 192.0.2.0/24    (TEST-NET-1)
  - 198.51.100.0/24 (TEST-NET-2)
  - 203.0.113.0/24  (TEST-NET-3)

All domains use .test TLD per RFC 2606.
"""

from __future__ import annotations

import hashlib
import json
import random
import string
from pathlib import Path


# Internal hosts (simulated corporate network)
INTERNAL_IPS: list[str] = [
    "192.0.2.10",   # workstation-1
    "192.0.2.11",   # workstation-2
    "192.0.2.12",   # workstation-3
    "192.0.2.20",   # server-1
    "192.0.2.100",  # dns-server
]

# External servers
EXTERNAL_IPS: list[str] = [
    "198.51.100.10",  # webserver.example.test
    "198.51.100.20",  # cdn.example.test
    "198.51.100.30",  # mail.example.test
    "198.51.100.40",  # api.service.test
    "198.51.100.50",  # update.vendor.test
]

# Suspicious external IPs
SUSPICIOUS_IPS: list[str] = [
    "203.0.113.50",   # C2 server (beacon target)
    "203.0.113.100",  # DNS tunneling resolver
    "203.0.113.200",  # Large data exfil target
]

# Normal domains
NORMAL_DOMAINS: list[str] = [
    "www.example.test",
    "mail.example.test",
    "cdn.example.test",
    "api.service.test",
    "docs.company.test",
    "news.media.test",
    "search.engine.test",
    "social.network.test",
    "cloud.storage.test",
    "update.vendor.test",
]

# Suspicious domains
SUSPICIOUS_DOMAINS: list[str] = [
    "data.exfil.test",        # DNS tunneling target
    "c2.malware.test",        # C2 callback domain
    "drop.badactor.test",     # Malware drop site
]


def _random_hex(length: int) -> str:
    """Generate a random hex string of given length."""
    return "".join(random.choices("0123456789abcdef", k=length))


def _high_entropy_subdomain(length: int = 40) -> str:
    """Generate a high-entropy subdomain label (simulating encoded data)."""
    chars = string.ascii_lowercase + string.digits
    return "".join(random.choices(chars, k=length))


def generate_normal_browsing(
    base_time: float,
    duration: float = 3600.0,
    count: int = 100,
) -> dict[str, list[dict[str, object]]]:
    """Generate normal web browsing traffic patterns."""
    packets: list[dict[str, object]] = []
    dns_queries: list[dict[str, object]] = []
    http_requests: list[dict[str, object]] = []
    tls_handshakes: list[dict[str, object]] = []

    for i in range(count):
        ts = base_time + random.uniform(0, duration)
        src_ip = random.choice(INTERNAL_IPS[:3])
        domain = random.choice(NORMAL_DOMAINS)
        dst_ip = random.choice(EXTERNAL_IPS)
        use_https = random.random() > 0.3

        # DNS query
        dns_queries.append({
            "timestamp": ts - 0.1,
            "src_ip": src_ip,
            "query_name": domain,
            "query_type": "A",
            "response_ips": [dst_ip],
            "response_code": 0,
            "ttl": random.choice([300, 600, 3600]),
        })

        # DNS packet
        packets.append({
            "timestamp": ts - 0.1,
            "src_ip": src_ip,
            "dst_ip": "192.0.2.100",
            "src_port": random.randint(49152, 65535),
            "dst_port": 53,
            "protocol": "UDP",
            "length": random.randint(60, 120),
        })

        if use_https:
            # TLS handshake
            tls_handshakes.append({
                "timestamp": ts,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "sni": domain,
                "tls_version": random.choice(["1.2", "1.3", "1.3", "1.3"]),
                "cipher_suites": ["TLS_AES_256_GCM_SHA384"],
                "is_self_signed": False,
            })

            # TLS packets (SYN, handshake, data)
            port = random.randint(49152, 65535)
            for offset, length in [(0, 60), (0.01, 517), (0.05, random.randint(200, 1500))]:
                packets.append({
                    "timestamp": ts + offset,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": port,
                    "dst_port": 443,
                    "protocol": "TCP",
                    "length": length,
                })
        else:
            # HTTP request
            path = random.choice([
                "/", "/index.html", "/api/v1/data", "/assets/style.css",
                "/images/logo.png", "/news/article?id=42", "/search?q=test",
            ])
            http_requests.append({
                "timestamp": ts,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "method": random.choice(["GET", "GET", "GET", "POST"]),
                "host": domain,
                "path": path,
                "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) TestBrowser/1.0",
                "content_length": random.randint(0, 500) if path == "/search?q=test" else 0,
                "status_code": 200,
                "response_size": random.randint(1000, 50000),
            })

            # HTTP packets
            port = random.randint(49152, 65535)
            packets.append({
                "timestamp": ts,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": port,
                "dst_port": 80,
                "protocol": "TCP",
                "length": random.randint(200, 1500),
            })

    return {
        "packets": packets,
        "dns_queries": dns_queries,
        "http_requests": http_requests,
        "tls_handshakes": tls_handshakes,
    }


def generate_beacon_traffic(
    base_time: float,
    interval: float = 60.0,
    jitter: float = 2.0,
    count: int = 60,
    src_ip: str = "192.0.2.10",
    dst_ip: str = "203.0.113.50",
    dst_port: int = 443,
) -> dict[str, list[dict[str, object]]]:
    """Generate C2 beaconing traffic -- periodic callbacks with low jitter."""
    packets: list[dict[str, object]] = []
    tls_handshakes: list[dict[str, object]] = []

    for i in range(count):
        ts = base_time + (i * interval) + random.uniform(-jitter, jitter)
        port = random.randint(49152, 65535)

        # Beacon connection
        packets.append({
            "timestamp": ts,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": port,
            "dst_port": dst_port,
            "protocol": "TCP",
            "length": random.randint(100, 300),
            "flags": {"SYN": True},
        })

        # Small data exchange
        packets.append({
            "timestamp": ts + 0.05,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": port,
            "dst_port": dst_port,
            "protocol": "TCP",
            "length": random.randint(50, 200),
        })

        # Response
        packets.append({
            "timestamp": ts + 0.1,
            "src_ip": dst_ip,
            "dst_ip": src_ip,
            "src_port": dst_port,
            "dst_port": port,
            "protocol": "TCP",
            "length": random.randint(50, 500),
        })

        # TLS handshake for the beacon
        tls_handshakes.append({
            "timestamp": ts,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "sni": "c2.malware.test",
            "tls_version": "1.2",
            "cipher_suites": ["TLS_RSA_WITH_AES_128_CBC_SHA"],
            "is_self_signed": True,
        })

    return {
        "packets": packets,
        "dns_queries": [],
        "http_requests": [],
        "tls_handshakes": tls_handshakes,
    }


def generate_dns_tunneling(
    base_time: float,
    duration: float = 3600.0,
    query_count: int = 200,
    src_ip: str = "192.0.2.11",
    base_domain: str = "data.exfil.test",
) -> dict[str, list[dict[str, object]]]:
    """Generate DNS tunneling traffic -- high-entropy subdomain queries."""
    packets: list[dict[str, object]] = []
    dns_queries: list[dict[str, object]] = []

    for i in range(query_count):
        ts = base_time + (i * (duration / query_count))
        subdomain = _high_entropy_subdomain(random.randint(30, 50))
        query_name = f"{subdomain}.{base_domain}"

        # Alternate between A and TXT queries
        query_type = "TXT" if i % 3 == 0 else "A"

        dns_queries.append({
            "timestamp": ts,
            "src_ip": src_ip,
            "query_name": query_name,
            "query_type": query_type,
            "response_ips": ["203.0.113.100"],
            "response_code": 0,
            "ttl": 60,
        })

        packets.append({
            "timestamp": ts,
            "src_ip": src_ip,
            "dst_ip": "192.0.2.100",
            "src_port": random.randint(49152, 65535),
            "dst_port": 53,
            "protocol": "UDP",
            "length": random.randint(80, 300),
        })

    return {
        "packets": packets,
        "dns_queries": dns_queries,
        "http_requests": [],
        "tls_handshakes": [],
    }


def generate_large_transfer(
    base_time: float,
    total_bytes: int = 52_428_800,  # 50 MB
    src_ip: str = "192.0.2.12",
    dst_ip: str = "203.0.113.200",
    dst_port: int = 443,
) -> dict[str, list[dict[str, object]]]:
    """Generate a large outbound data transfer (simulated exfiltration)."""
    packets: list[dict[str, object]] = []
    tls_handshakes: list[dict[str, object]] = []

    # Initial TLS handshake
    tls_handshakes.append({
        "timestamp": base_time,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "sni": "drop.badactor.test",
        "tls_version": "1.2",
        "cipher_suites": ["TLS_RSA_WITH_AES_256_CBC_SHA"],
        "is_self_signed": True,
    })

    # Send data in chunks
    bytes_sent = 0
    ts = base_time + 0.5
    while bytes_sent < total_bytes:
        chunk_size = min(random.randint(1000, 1460), total_bytes - bytes_sent)
        packets.append({
            "timestamp": ts,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": 50000,
            "dst_port": dst_port,
            "protocol": "TCP",
            "length": chunk_size,
        })
        bytes_sent += chunk_size
        ts += random.uniform(0.0001, 0.001)

    return {
        "packets": packets,
        "dns_queries": [],
        "http_requests": [],
        "tls_handshakes": tls_handshakes,
    }


def generate_suspicious_http(
    base_time: float,
    count: int = 15,
) -> dict[str, list[dict[str, object]]]:
    """Generate HTTP requests with suspicious characteristics."""
    packets: list[dict[str, object]] = []
    http_requests: list[dict[str, object]] = []

    suspicious_requests = [
        ("GET", "/../../etc/passwd", "python-requests/2.28.0"),
        ("GET", "/.env", "curl/7.88.0"),
        ("GET", "/.git/config", "Go-http-client/1.1"),
        ("POST", "/shell.php", "Mozilla/5.0"),
        ("GET", "/phpmyadmin/index.php", "sqlmap/1.7"),
        ("POST", "/wp-admin/admin-ajax.php?action=upload", "PowerShell/7.3"),
        ("GET", "/cgi-bin/test.sh", "Nikto/2.1.6"),
        ("POST", "/api/data", "python-requests/2.28.0"),
    ]

    for i in range(count):
        ts = base_time + random.uniform(0, 1800)
        src_ip = "203.0.113.50"
        dst_ip = "192.0.2.20"
        method, path, ua = random.choice(suspicious_requests)

        http_requests.append({
            "timestamp": ts,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "method": method,
            "host": "192.0.2.20",
            "path": path,
            "user_agent": ua,
            "content_length": random.randint(0, 5000) if method == "POST" else 0,
            "status_code": random.choice([200, 403, 404, 500]),
            "response_size": random.randint(100, 5000),
        })

        packets.append({
            "timestamp": ts,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": random.randint(49152, 65535),
            "dst_port": 80,
            "protocol": "TCP",
            "length": random.randint(200, 1000),
        })

    return {
        "packets": packets,
        "dns_queries": [],
        "http_requests": http_requests,
        "tls_handshakes": [],
    }


def _merge_data(
    *datasets: dict[str, list[dict[str, object]]],
) -> dict[str, list[dict[str, object]]]:
    """Merge multiple datasets into one."""
    merged: dict[str, list[dict[str, object]]] = {
        "packets": [],
        "dns_queries": [],
        "http_requests": [],
        "tls_handshakes": [],
    }

    for ds in datasets:
        for key in merged:
            merged[key].extend(ds.get(key, []))

    # Sort all by timestamp
    for key in merged:
        merged[key].sort(key=lambda x: float(x.get("timestamp", 0)))  # type: ignore[arg-type]

    return merged


def generate_synthetic_capture(
    base_time: float = 1700000000.0,
    seed: int = 42,
) -> dict[str, object]:
    """Generate a complete synthetic network capture dataset.

    Includes:
    - Normal web browsing traffic (HTTP/HTTPS)
    - DNS queries for legitimate domains
    - C2 beacon pattern (connections to 203.0.113.50 every 60s)
    - DNS tunneling (high-entropy subdomains to data.exfil.test)
    - Large outbound transfer (50MB+ to single destination)
    - Suspicious HTTP requests (attack tool user agents, malicious URIs)
    """
    random.seed(seed)

    # Normal traffic
    normal = generate_normal_browsing(base_time, duration=3600.0, count=150)

    # C2 beaconing
    beacon = generate_beacon_traffic(
        base_time, interval=60.0, jitter=2.0, count=60,
    )

    # DNS tunneling
    tunneling = generate_dns_tunneling(
        base_time, duration=3600.0, query_count=200,
    )

    # Large transfer
    transfer = generate_large_transfer(
        base_time + 1800.0, total_bytes=52_428_800,
    )

    # Suspicious HTTP
    sus_http = generate_suspicious_http(base_time)

    # Merge all data
    merged = _merge_data(normal, beacon, tunneling, transfer, sus_http)

    return {
        "metadata": {
            "description": "Synthetic network capture for PCAP analyzer demonstration",
            "generated_seed": seed,
            "base_timestamp": base_time,
            "duration_seconds": 3600,
            "total_packets": len(merged["packets"]),
            "total_dns_queries": len(merged["dns_queries"]),
            "total_http_requests": len(merged["http_requests"]),
            "total_tls_handshakes": len(merged["tls_handshakes"]),
            "injected_patterns": [
                "C2 beacon: 192.0.2.10 -> 203.0.113.50:443 every 60s",
                "DNS tunneling: 192.0.2.11 -> data.exfil.test (high entropy)",
                "Large transfer: 192.0.2.12 -> 203.0.113.200:443 (50MB+)",
                "Suspicious HTTP: attack tool user agents and malicious URIs",
            ],
        },
        **merged,
    }


def save_synthetic_capture(
    output_path: str | Path,
    base_time: float = 1700000000.0,
    seed: int = 42,
) -> Path:
    """Generate and save a synthetic capture to a JSON file."""
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    data = generate_synthetic_capture(base_time, seed)

    with open(output_path, "w") as f:
        json.dump(data, f, indent=2)

    return output_path
