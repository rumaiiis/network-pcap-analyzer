# Network PCAP Analyzer

[![CI](https://github.com/rumaiiis/network-pcap-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/network-pcap-analyzer/actions/workflows/ci.yml)

A command-line network packet capture (PCAP) analysis tool built for security analysts. Parses PCAP files and synthetic JSON captures to extract DNS queries, HTTP requests, TLS handshake details, detect C2 beaconing patterns, identify data exfiltration indicators, and produce timeline-based analysis with dark-themed HTML reports.

## Architecture

```mermaid
graph TD
    A[CLI - argparse] --> B[Parser]
    B --> C[PCAP Binary Parser]
    B --> D[JSON Packet Parser]
    C --> E[Packet Objects]
    D --> E
    E --> F[DNS Analyzer]
    E --> G[HTTP Analyzer]
    E --> H[TLS Analyzer]
    E --> I[Beacon Detector]
    F --> J[Exfil Detector]
    E --> J
    F --> K[Timeline Builder]
    G --> K
    H --> K
    I --> K
    J --> K
    K --> L[HTML Reporter]
    L --> M[Dark-Themed Dashboard]

    style A fill:#1e293b,stroke:#3b82f6,color:#f1f5f9
    style B fill:#1e293b,stroke:#3b82f6,color:#f1f5f9
    style F fill:#1e293b,stroke:#22c55e,color:#f1f5f9
    style G fill:#1e293b,stroke:#22c55e,color:#f1f5f9
    style H fill:#1e293b,stroke:#22c55e,color:#f1f5f9
    style I fill:#1e293b,stroke:#ef4444,color:#f1f5f9
    style J fill:#1e293b,stroke:#ef4444,color:#f1f5f9
    style K fill:#1e293b,stroke:#a855f7,color:#f1f5f9
    style L fill:#1e293b,stroke:#f59e0b,color:#f1f5f9
    style M fill:#1e293b,stroke:#f59e0b,color:#f1f5f9
```

### Module Layout

```
src/pcap_analyzer/
    __init__.py          -- Package init and version
    __main__.py          -- python -m pcap_analyzer support
    cli.py               -- argparse CLI with subcommands
    models.py            -- Dataclasses for all data structures
    parser.py            -- PCAP binary + JSON format parsers
    dns_analyzer.py      -- DNS query extraction and tunneling detection
    http_analyzer.py     -- HTTP request analysis and suspicious pattern detection
    tls_analyzer.py      -- TLS SNI extraction and version analysis
    beacon_detector.py   -- Periodic callback (C2 beaconing) detection
    exfil_detector.py    -- Data exfiltration heuristics
    timeline.py          -- Chronological event timeline construction
    reporter.py          -- Dark-themed HTML report generation
    sample_data.py       -- Synthetic network data generator
```

## Installation

```bash
# Clone and install
git clone https://github.com/rumaiiis/network-pcap-analyzer.git
cd network-pcap-analyzer
pip install -e .

# With optional scapy support
pip install -e ".[scapy]"

# With development dependencies
pip install -e ".[dev]"
```

## Usage

### Generate Synthetic Data

The tool ships with a synthetic data generator that creates realistic network traffic patterns, including injected attack indicators:

```bash
pcap-analyzer generate -o samples/synthetic_capture.json
```

### Full Analysis

Run all analysis modules against a capture file and optionally generate an HTML report:

```bash
# Console output
pcap-analyzer analyze samples/synthetic_capture.json

# With HTML report
pcap-analyzer analyze samples/synthetic_capture.json -o report.html
```

### Individual Analysis Modules

```bash
# DNS analysis -- query frequency, tunneling detection, entropy analysis
pcap-analyzer dns samples/synthetic_capture.json

# HTTP analysis -- request extraction, suspicious user agents, malicious URIs
pcap-analyzer http samples/synthetic_capture.json

# TLS analysis -- SNI extraction, version distribution, self-signed certs
pcap-analyzer tls samples/synthetic_capture.json

# Beacon detection -- periodic callback pattern identification
pcap-analyzer beacon samples/synthetic_capture.json
pcap-analyzer beacon samples/synthetic_capture.json --jitter-threshold 0.2 --min-connections 10

# Exfiltration detection -- large transfers, DNS tunneling, unusual ports
pcap-analyzer exfil samples/synthetic_capture.json --threshold 5000000
```

### HTML Report

Generate a standalone dark-themed HTML dashboard:

```bash
pcap-analyzer report samples/synthetic_capture.json -o dashboard.html
```

## Detection Logic

### C2 Beaconing Detection

The beacon detector identifies periodic callback patterns characteristic of command-and-control (C2) communication:

1. **Group connections** by `(src_ip, dst_ip, dst_port)` tuples
2. **Sort by timestamp** within each group
3. **Compute inter-arrival times** between consecutive connections
4. **Calculate statistics** -- mean interval and standard deviation
5. **Evaluate jitter ratio** -- `std_dev / mean`
   - If jitter ratio < 0.15 (low variation) AND connection count > 5: flag as potential beacon
6. **Confidence scoring** based on:
   - Jitter ratio (lower = more confident)
   - Connection count (more connections = more confident)
   - Interval range (10s--3600s is typical for real C2)

Example output:
```
[!] BEACON: 192.0.2.10 -> 203.0.113.50:443
    Connections: 60
    Mean interval: 60.02s
    Jitter ratio: 0.0332
    Confidence: 95.00%
```

### DNS Tunneling Detection

DNS tunneling is identified through statistical analysis of query patterns:

1. **Count queries per base domain** over the analysis window
2. **Compute Shannon entropy** of subdomain labels (high entropy indicates encoded/encrypted data)
3. **Flag domains** meeting all criteria:
   - Query rate > 50 per hour
   - Average subdomain entropy > 3.5 bits
   - Average subdomain label length > 30 characters
4. **Check for TXT record queries** -- a common exfiltration channel that allows larger payloads
5. **Confidence scoring** -- weighted sum of matching criteria

### Data Exfiltration Heuristics

Three independent heuristics run in parallel:

- **Large outbound transfers** -- Aggregate bytes per destination and flag transfers exceeding the configurable threshold (default 10 MB). Severity scales with volume.
- **DNS-based exfiltration** -- Combines the DNS tunneling indicators with volume analysis. High-entropy subdomains carrying encoded data chunks are a strong indicator.
- **Unusual port usage** -- Flags high-volume traffic on standard service ports (80, 443, 53) that may indicate protocol tunneling or misuse.

### HTTP Threat Indicators

- **Suspicious user agents** -- Detects known attack tool signatures (sqlmap, nikto, gobuster, python-requests in suspicious contexts, PowerShell, etc.)
- **Malicious URI patterns** -- Matches against path traversal (`../../`), web shell paths (`shell.php`), admin panel probing (`/phpmyadmin`), and injection attempts
- **Large POST payloads** -- Flags POST requests with unusually large content bodies

### TLS Analysis

- **Insecure versions** -- Flags SSL 3.0, TLS 1.0, and TLS 1.1 connections
- **Self-signed certificates** -- Identifies connections using self-signed certs (common in C2 infrastructure)
- **SNI/IP mismatches** -- Detects connections where the Server Name Indication does not match expected IP mappings

## Synthetic Data

All sample data is fully synthetic. No real network captures are included. The generator creates:

- **Normal web browsing** -- HTTP/HTTPS requests to test domains with standard browser user agents
- **DNS queries** -- Lookups for legitimate-looking `.test` TLD domains
- **C2 beacon pattern** -- Connections from `192.0.2.10` to `203.0.113.50` every 60 seconds with ~2s jitter
- **DNS tunneling** -- High-entropy subdomain queries to `data.exfil.test` at high frequency
- **Large data transfer** -- 50MB+ outbound to a single destination (`203.0.113.200`)
- **Attack tool HTTP** -- Requests with suspicious user agents and malicious URI patterns

All IP addresses use RFC 5737 test ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). All domain names use the `.test` TLD per RFC 2606.

## Running Tests

```bash
pip install -e ".[dev]"
python -m pytest tests/ -v
```

The test suite contains 107 tests covering all modules: models, parser, DNS analyzer, HTTP analyzer, TLS analyzer, beacon detector, exfiltration detector, timeline builder, HTML reporter, sample data generator, and CLI.

## Limitations

- **Binary PCAP parsing** is limited to Ethernet link-layer (type 1) with IPv4. VLAN-tagged frames, IPv6, and other encapsulations are not supported.
- **Protocol extraction** from raw packets is heuristic-based. Without scapy, deep packet inspection is limited to basic header parsing.
- **DNS extraction** from raw UDP payloads handles simple label-based names but does not support DNS message compression (pointer labels).
- **HTTP parsing** only handles plain-text HTTP on port 80. HTTPS payload inspection requires TLS decryption, which is not performed.
- **TLS SNI extraction** from raw packets uses a simplified search for the SNI extension and may miss some Client Hello variants.
- **Beacon detection** uses statistical analysis of timing patterns. Sophisticated C2 frameworks with high jitter, random intervals, or domain fronting will not be detected by interval analysis alone.
- **Exfiltration heuristics** are volume and entropy based. Low-and-slow exfiltration below thresholds or steganographic techniques will evade detection.
- **No real-time capture** -- the tool analyzes pre-captured files only. For live capture, use tcpdump or tshark to generate PCAP files first.
- **Synthetic data only** -- included sample data is generated, not from real network traffic. Detection tuning on real captures may require threshold adjustments.

## See Also

- [evtx-triage](https://github.com/rumaiiis/evtx-triage) -- DFIR triage tool for Windows event log analysis
- [threat-intel-aggregator](https://github.com/rumaiiis/threat-intel-aggregator) -- IOC aggregation from public feeds with STIX/Sentinel export
- [yara-forge](https://github.com/rumaiiis/yara-forge) -- YARA rule development workbench for malware analysis

## Author

**Rumais PP** -- Cyber Threat Detection Engineer -- [rumaiiis.github.io](https://rumaiiis.github.io) -- [LinkedIn](https://www.linkedin.com/in/rumais-pp)

## License

MIT License -- Copyright (c) 2026 Rumais PP. See [LICENSE](LICENSE) for details.
