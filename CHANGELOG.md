# Changelog

## 0.3.0
- HTML analysis report with full timeline, protocol distribution, and detection summaries
- DNS tunneling detection using query rate, subdomain entropy, and TXT record heuristics
- Data exfiltration heuristics for volume, DNS-based, and port misuse patterns
- TLS analysis with insecure version flagging and self-signed certificate detection

## 0.2.0
- C2 beacon detection via inter-arrival time jitter analysis with confidence scoring
- HTTP indicator detection for attack tool user agents, path traversal, and web shells
- Connection grouping by (src_ip, dst_ip, dst_port) with statistical profiling
- Synthetic capture generator with injected attack patterns for testing

## 0.1.0
- Initial release
- PCAP and JSON packet capture parser with auto-format detection
- DNS query extraction with frequency analysis and high-entropy domain flagging
- Protocol distribution and timeline builder for network forensics
