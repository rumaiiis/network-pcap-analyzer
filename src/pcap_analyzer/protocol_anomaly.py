"""Protocol anomaly scoring -- flags unusual port/protocol combinations."""

from __future__ import annotations

from dataclasses import dataclass, field

from pcap_analyzer.models import Packet, Protocol, Severity


@dataclass
class ProtocolAnomaly:
    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: Protocol
    anomaly_type: str
    severity: Severity
    description: str
    score: float = 0.0
    packet_count: int = 0


WELL_KNOWN_PORTS: dict[int, tuple[Protocol, str]] = {
    22: (Protocol.TCP, "SSH"),
    23: (Protocol.TCP, "Telnet"),
    25: (Protocol.TCP, "SMTP"),
    53: (Protocol.UDP, "DNS"),
    80: (Protocol.TCP, "HTTP"),
    110: (Protocol.TCP, "POP3"),
    143: (Protocol.TCP, "IMAP"),
    443: (Protocol.TCP, "HTTPS"),
    445: (Protocol.TCP, "SMB"),
    993: (Protocol.TCP, "IMAPS"),
    995: (Protocol.TCP, "POP3S"),
    1433: (Protocol.TCP, "MSSQL"),
    3306: (Protocol.TCP, "MySQL"),
    3389: (Protocol.TCP, "RDP"),
    5432: (Protocol.TCP, "PostgreSQL"),
    5900: (Protocol.TCP, "VNC"),
    8080: (Protocol.TCP, "HTTP-ALT"),
    8443: (Protocol.TCP, "HTTPS-ALT"),
}

SUSPICIOUS_PORTS = {
    4444: "Metasploit default handler",
    5555: "Common reverse shell",
    6666: "IRC backdoor",
    6667: "IRC (possible C2)",
    8888: "Common alternative web/C2",
    9001: "Tor default",
    9050: "Tor SOCKS",
    31337: "Back Orifice / elite port",
    1234: "Common test/backdoor port",
    12345: "NetBus backdoor",
}

HIGH_PORT_THRESHOLD = 49152


def detect_anomalies(packets: list[Packet]) -> list[ProtocolAnomaly]:
    anomalies: list[ProtocolAnomaly] = []

    conn_counts: dict[tuple, int] = {}
    for pkt in packets:
        key = (pkt.src_ip, pkt.dst_ip, pkt.dst_port, pkt.protocol)
        conn_counts[key] = conn_counts.get(key, 0) + 1

    seen_anomalies: set[str] = set()

    for (src, dst, port, proto), count in conn_counts.items():
        # Port/protocol mismatch
        if port in WELL_KNOWN_PORTS:
            expected_proto, service = WELL_KNOWN_PORTS[port]
            if proto != expected_proto:
                key = f"mismatch-{dst}-{port}-{proto.value}"
                if key not in seen_anomalies:
                    seen_anomalies.add(key)
                    anomalies.append(ProtocolAnomaly(
                        src_ip=src, dst_ip=dst, dst_port=port, protocol=proto,
                        anomaly_type="port_protocol_mismatch",
                        severity=Severity.MEDIUM,
                        description=(
                            f"Port {port} ({service}) typically uses {expected_proto.value} "
                            f"but traffic is {proto.value}"
                        ),
                        score=6.0,
                        packet_count=count,
                    ))

        # Suspicious ports
        if port in SUSPICIOUS_PORTS:
            key = f"suspicious-{dst}-{port}"
            if key not in seen_anomalies:
                seen_anomalies.add(key)
                reason = SUSPICIOUS_PORTS[port]
                anomalies.append(ProtocolAnomaly(
                    src_ip=src, dst_ip=dst, dst_port=port, protocol=proto,
                    anomaly_type="suspicious_port",
                    severity=Severity.HIGH,
                    description=f"Traffic to port {port} -- known for: {reason}",
                    score=8.0,
                    packet_count=count,
                ))

        # DNS over TCP (non-standard, can indicate tunneling)
        if port == 53 and proto == Protocol.TCP and count > 10:
            key = f"dns-tcp-{dst}"
            if key not in seen_anomalies:
                seen_anomalies.add(key)
                anomalies.append(ProtocolAnomaly(
                    src_ip=src, dst_ip=dst, dst_port=port, protocol=proto,
                    anomaly_type="dns_over_tcp",
                    severity=Severity.MEDIUM,
                    description=(
                        f"High volume DNS over TCP ({count} packets) to {dst} -- "
                        "possible DNS tunneling or zone transfer"
                    ),
                    score=5.0,
                    packet_count=count,
                ))

        # High ephemeral port with high packet count
        if port >= HIGH_PORT_THRESHOLD and count > 50:
            key = f"ephemeral-{dst}-{port}"
            if key not in seen_anomalies:
                seen_anomalies.add(key)
                anomalies.append(ProtocolAnomaly(
                    src_ip=src, dst_ip=dst, dst_port=port, protocol=proto,
                    anomaly_type="high_volume_ephemeral",
                    severity=Severity.LOW,
                    description=(
                        f"High traffic volume ({count} packets) to ephemeral port {port} on {dst}"
                    ),
                    score=3.0,
                    packet_count=count,
                ))

    anomalies.sort(key=lambda a: a.score, reverse=True)
    return anomalies


def anomaly_summary(anomalies: list[ProtocolAnomaly]) -> dict:
    by_type: dict[str, int] = {}
    for a in anomalies:
        by_type[a.anomaly_type] = by_type.get(a.anomaly_type, 0) + 1

    total_score = sum(a.score for a in anomalies)
    return {
        "total_anomalies": len(anomalies),
        "total_score": total_score,
        "by_type": by_type,
        "critical": sum(1 for a in anomalies if a.severity == Severity.CRITICAL),
        "high": sum(1 for a in anomalies if a.severity == Severity.HIGH),
        "medium": sum(1 for a in anomalies if a.severity == Severity.MEDIUM),
        "low": sum(1 for a in anomalies if a.severity == Severity.LOW),
    }
