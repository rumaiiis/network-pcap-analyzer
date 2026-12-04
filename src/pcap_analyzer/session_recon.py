"""TCP session reconstruction -- reassembles TCP streams from packet data."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from pcap_analyzer.models import Packet, Protocol


@dataclass
class TCPSession:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    start_time: float
    end_time: float = 0.0
    packets_sent: int = 0
    packets_received: int = 0
    bytes_sent: int = 0
    bytes_received: int = 0
    state: str = "unknown"
    has_syn: bool = False
    has_fin: bool = False
    has_rst: bool = False
    duration: float = 0.0
    retransmits: int = 0

    @property
    def total_packets(self) -> int:
        return self.packets_sent + self.packets_received

    @property
    def total_bytes(self) -> int:
        return self.bytes_sent + self.bytes_received

    @property
    def is_complete(self) -> bool:
        return self.has_syn and (self.has_fin or self.has_rst)

    @property
    def service_guess(self) -> str:
        port = min(self.src_port, self.dst_port)
        services = {
            22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
            80: "HTTP", 443: "HTTPS", 445: "SMB", 993: "IMAPS",
            3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
            8080: "HTTP-Alt", 8443: "HTTPS-Alt",
        }
        return services.get(port, f"port-{port}")


def reconstruct_sessions(packets: list[Packet]) -> list[TCPSession]:
    tcp_packets = [p for p in packets if p.protocol == Protocol.TCP]
    if not tcp_packets:
        return []

    sessions: dict[tuple, TCPSession] = {}

    for pkt in sorted(tcp_packets, key=lambda p: p.timestamp):
        fwd_key = (pkt.src_ip, pkt.dst_ip, pkt.src_port, pkt.dst_port)
        rev_key = (pkt.dst_ip, pkt.src_ip, pkt.dst_port, pkt.src_port)

        key = None
        is_forward = True
        if fwd_key in sessions:
            key = fwd_key
            is_forward = True
        elif rev_key in sessions:
            key = rev_key
            is_forward = False
        else:
            key = fwd_key
            is_forward = True
            sessions[key] = TCPSession(
                src_ip=pkt.src_ip,
                dst_ip=pkt.dst_ip,
                src_port=pkt.src_port,
                dst_port=pkt.dst_port,
                start_time=pkt.timestamp,
            )

        session = sessions[key]
        session.end_time = max(session.end_time, pkt.timestamp)

        if is_forward:
            session.packets_sent += 1
            session.bytes_sent += pkt.length
        else:
            session.packets_received += 1
            session.bytes_received += pkt.length

        flags = pkt.flags
        if flags.get("SYN"):
            session.has_syn = True
        if flags.get("FIN"):
            session.has_fin = True
        if flags.get("RST"):
            session.has_rst = True

    result = list(sessions.values())
    for s in result:
        s.duration = s.end_time - s.start_time if s.end_time > s.start_time else 0
        if s.has_syn and s.has_fin:
            s.state = "completed"
        elif s.has_syn and s.has_rst:
            s.state = "reset"
        elif s.has_syn:
            s.state = "open"
        else:
            s.state = "partial"

    result.sort(key=lambda s: s.start_time)
    return result


def session_summary(sessions: list[TCPSession]) -> dict:
    if not sessions:
        return {"total": 0, "by_state": {}, "by_service": {}}

    by_state: dict[str, int] = {}
    by_service: dict[str, int] = {}
    total_bytes = 0
    total_duration = 0.0

    for s in sessions:
        by_state[s.state] = by_state.get(s.state, 0) + 1
        svc = s.service_guess
        by_service[svc] = by_service.get(svc, 0) + 1
        total_bytes += s.total_bytes
        total_duration += s.duration

    return {
        "total": len(sessions),
        "by_state": by_state,
        "by_service": dict(sorted(by_service.items(), key=lambda x: -x[1])),
        "total_bytes": total_bytes,
        "avg_duration": total_duration / len(sessions) if sessions else 0,
        "longest_session": max(sessions, key=lambda s: s.duration),
        "largest_session": max(sessions, key=lambda s: s.total_bytes),
    }
