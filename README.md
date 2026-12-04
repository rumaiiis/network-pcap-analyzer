# Network PCAP Analyzer

[![CI](https://github.com/rumaiiis/network-pcap-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/network-pcap-analyzer/actions/workflows/ci.yml)

```bash
pcap-analyzer analyze capture.json -o report.html
```

Parse PCAP files or JSON packet captures, extract protocol details, detect C2 beaconing and data exfiltration, and get back an HTML report with a full timeline. Built to speed up network forensics during IR engagements.

## How detection works

### C2 beacon detection

Groups connections by `(src_ip, dst_ip, dst_port)`, computes inter-arrival times, and calculates jitter ratio (`std_dev / mean`). Low jitter + high connection count = likely beacon.

```
[!] BEACON: 192.0.2.10 -> 203.0.113.50:443
    Connections: 60 | Mean interval: 60.02s | Jitter: 0.0332 | Confidence: 95.00%
```

Confidence scoring factors in jitter ratio, connection volume, and whether the interval falls in the typical C2 range (10s to 3600s).

### DNS tunneling

Counts queries per base domain, computes Shannon entropy on subdomain labels, and flags domains with:
- Query rate above 50/hr
- Average subdomain entropy above 3.5 bits
- Subdomain labels longer than 30 characters
- TXT record queries (common for larger payloads)

### Exfiltration heuristics

Three independent checks run in parallel:
- **Volume**: aggregate bytes per destination, flag anything over threshold (default 10 MB)
- **DNS-based**: high-entropy subdomains carrying encoded chunks
- **Port misuse**: high-volume traffic on standard ports (80, 443, 53) that looks like tunneling

### HTTP indicators

Catches attack tool user agents (sqlmap, nikto, gobuster, PowerShell downloaders), path traversal attempts, web shell access patterns, and large POST payloads.

### TLS

Flags SSL 3.0 / TLS 1.0 / 1.1, self-signed certificates (common in C2 infra), and SNI-to-IP mismatches.

## Usage

```bash
# Generate synthetic capture with injected attack patterns
pcap-analyzer generate -o samples/synthetic_capture.json

# Full analysis with report
pcap-analyzer analyze samples/synthetic_capture.json -o report.html

# Individual modules
pcap-analyzer dns samples/synthetic_capture.json
pcap-analyzer http samples/synthetic_capture.json
pcap-analyzer tls samples/synthetic_capture.json
pcap-analyzer beacon samples/synthetic_capture.json --jitter-threshold 0.2 --min-connections 10
pcap-analyzer exfil samples/synthetic_capture.json --threshold 5000000
```

## Install

```bash
git clone https://github.com/rumaiiis/network-pcap-analyzer.git
cd network-pcap-analyzer
pip install -e .

# Optional: scapy for deeper packet inspection
pip install -e ".[scapy]"
```

## Tests

107 tests covering all modules.

```bash
pip install -e ".[dev]"
python -m pytest tests/ -v
```

## Limitations

- Binary PCAP parsing handles Ethernet + IPv4 only. No VLAN, no IPv6.
- Without scapy, protocol extraction is basic header parsing.
- DNS parser doesn't handle compression (pointer labels).
- HTTP analysis covers plain-text port 80 only. No HTTPS decryption.
- TLS SNI extraction uses a simplified search, may miss unusual Client Hello formats.
- Beacon detection is statistical. High-jitter C2 or domain fronting will evade it.
- Exfil checks are volume/entropy based. Low-and-slow or stego techniques won't trigger.
- Offline only. For live capture, use tcpdump/tshark first, then feed the PCAP here.
- Sample data is synthetic. Thresholds may need tuning for real traffic.

## Related

- [evtx-triage](https://github.com/rumaiiis/evtx-triage) -- Windows event log triage for DFIR
- [threat-intel-aggregator](https://github.com/rumaiiis/threat-intel-aggregator) -- IOC feed aggregation with STIX/Sentinel export
- [yara-forge](https://github.com/rumaiiis/yara-forge) -- YARA rule development workbench

## License

MIT
