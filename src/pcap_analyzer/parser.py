"""Parse PCAP file format and JSON-based synthetic packet data."""

from __future__ import annotations

import json
import struct
from pathlib import Path
from typing import BinaryIO

from pcap_analyzer.models import Packet, Protocol

# PCAP magic numbers
PCAP_MAGIC_LE = 0xA1B2C3D4
PCAP_MAGIC_BE = 0xD4C3B2A1

# Ethernet type constants
ETHERTYPE_IP = 0x0800

# IP protocol numbers
IPPROTO_TCP = 6
IPPROTO_UDP = 17
IPPROTO_ICMP = 1


def _protocol_from_number(proto_num: int) -> Protocol:
    """Map IP protocol number to Protocol enum."""
    mapping = {
        IPPROTO_TCP: Protocol.TCP,
        IPPROTO_UDP: Protocol.UDP,
        IPPROTO_ICMP: Protocol.ICMP,
    }
    return mapping.get(proto_num, Protocol.OTHER)


def _protocol_from_string(proto_str: str) -> Protocol:
    """Map protocol string to Protocol enum."""
    mapping = {
        "TCP": Protocol.TCP,
        "tcp": Protocol.TCP,
        "UDP": Protocol.UDP,
        "udp": Protocol.UDP,
        "ICMP": Protocol.ICMP,
        "icmp": Protocol.ICMP,
    }
    return mapping.get(proto_str, Protocol.OTHER)


def parse_pcap_global_header(f: BinaryIO) -> tuple[bool, int, int]:
    """Parse the PCAP global header.

    Returns:
        Tuple of (is_little_endian, snap_length, link_type).

    Raises:
        ValueError: If the file is not a valid PCAP file.
    """
    header_data = f.read(24)
    if len(header_data) < 24:
        raise ValueError("File too short to contain a valid PCAP header")

    magic = struct.unpack("<I", header_data[:4])[0]

    if magic == PCAP_MAGIC_LE:
        endian = "<"
    elif magic == PCAP_MAGIC_BE:
        endian = ">"
    else:
        raise ValueError(
            f"Invalid PCAP magic number: 0x{magic:08X}. "
            "Expected 0xA1B2C3D4 or 0xD4C3B2A1"
        )

    _version_major, _version_minor, _thiszone, _sigfigs, snap_length, link_type = (
        struct.unpack(f"{endian}HHiIII", header_data[4:])
    )

    is_little_endian = endian == "<"
    return is_little_endian, snap_length, link_type


def parse_pcap_packet_header(
    f: BinaryIO, is_little_endian: bool
) -> tuple[float, int, int] | None:
    """Parse a single PCAP packet record header.

    Returns:
        Tuple of (timestamp, captured_length, original_length) or None at EOF.
    """
    endian = "<" if is_little_endian else ">"
    header_data = f.read(16)
    if len(header_data) < 16:
        return None

    ts_sec, ts_usec, incl_len, orig_len = struct.unpack(
        f"{endian}IIII", header_data
    )
    timestamp = ts_sec + ts_usec / 1_000_000.0
    return timestamp, incl_len, orig_len


def parse_ethernet_frame(data: bytes) -> tuple[int, bytes] | None:
    """Parse Ethernet frame, return (ethertype, payload)."""
    if len(data) < 14:
        return None
    ethertype = struct.unpack("!H", data[12:14])[0]
    return ethertype, data[14:]


def parse_ip_header(data: bytes) -> dict[str, int | str | bytes] | None:
    """Parse IPv4 header and return extracted fields."""
    if len(data) < 20:
        return None

    version_ihl = data[0]
    version = (version_ihl >> 4) & 0xF
    if version != 4:
        return None

    ihl = (version_ihl & 0xF) * 4
    if len(data) < ihl:
        return None

    total_length = struct.unpack("!H", data[2:4])[0]
    protocol = data[9]

    src_ip = f"{data[12]}.{data[13]}.{data[14]}.{data[15]}"
    dst_ip = f"{data[16]}.{data[17]}.{data[18]}.{data[19]}"

    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": protocol,
        "total_length": total_length,
        "header_length": ihl,
        "payload": data[ihl:],
    }


def parse_tcp_header(data: bytes) -> dict[str, int | bytes] | None:
    """Parse TCP header and return ports and payload."""
    if len(data) < 20:
        return None

    src_port, dst_port = struct.unpack("!HH", data[:4])
    data_offset = ((data[12] >> 4) & 0xF) * 4
    if len(data) < data_offset:
        return None

    flags = data[13]
    return {
        "src_port": src_port,
        "dst_port": dst_port,
        "flags": {
            "SYN": bool(flags & 0x02),
            "ACK": bool(flags & 0x10),
            "FIN": bool(flags & 0x01),
            "RST": bool(flags & 0x04),
            "PSH": bool(flags & 0x08),
        },
        "payload": data[data_offset:],
    }


def parse_udp_header(data: bytes) -> dict[str, int | bytes] | None:
    """Parse UDP header and return ports and payload."""
    if len(data) < 8:
        return None

    src_port, dst_port, length, _checksum = struct.unpack("!HHHH", data[:8])
    return {
        "src_port": src_port,
        "dst_port": dst_port,
        "length": length,
        "payload": data[8:],
    }


def parse_pcap_file(filepath: str | Path) -> list[Packet]:
    """Parse a PCAP file and return a list of Packet objects.

    Supports standard PCAP format with Ethernet link layer.
    """
    filepath = Path(filepath)
    packets: list[Packet] = []

    with open(filepath, "rb") as f:
        is_le, _snap_len, link_type = parse_pcap_global_header(f)

        if link_type != 1:  # Ethernet
            raise ValueError(
                f"Unsupported link type: {link_type}. Only Ethernet (1) is supported."
            )

        while True:
            pkt_header = parse_pcap_packet_header(f, is_le)
            if pkt_header is None:
                break

            timestamp, incl_len, _orig_len = pkt_header
            raw_data = f.read(incl_len)
            if len(raw_data) < incl_len:
                break

            eth_result = parse_ethernet_frame(raw_data)
            if eth_result is None:
                continue

            ethertype, eth_payload = eth_result
            if ethertype != ETHERTYPE_IP:
                continue

            ip_result = parse_ip_header(eth_payload)
            if ip_result is None:
                continue

            protocol = _protocol_from_number(int(ip_result["protocol"]))
            src_ip = str(ip_result["src_ip"])
            dst_ip = str(ip_result["dst_ip"])
            ip_payload = bytes(ip_result["payload"])  # type: ignore[arg-type]

            src_port = 0
            dst_port = 0
            transport_payload = b""
            flags: dict[str, bool] = {}

            if protocol == Protocol.TCP:
                tcp_result = parse_tcp_header(ip_payload)
                if tcp_result is not None:
                    src_port = int(tcp_result["src_port"])
                    dst_port = int(tcp_result["dst_port"])
                    transport_payload = bytes(tcp_result["payload"])  # type: ignore[arg-type]
                    flags = dict(tcp_result["flags"])  # type: ignore[arg-type]
            elif protocol == Protocol.UDP:
                udp_result = parse_udp_header(ip_payload)
                if udp_result is not None:
                    src_port = int(udp_result["src_port"])
                    dst_port = int(udp_result["dst_port"])
                    transport_payload = bytes(udp_result["payload"])  # type: ignore[arg-type]

            packets.append(Packet(
                timestamp=timestamp,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=protocol,
                length=len(raw_data),
                payload=transport_payload,
                flags=flags,
            ))

    return packets


def parse_json_packets(filepath: str | Path) -> list[Packet]:
    """Parse packets from a JSON file (synthetic data format).

    Expected JSON structure:
    {
        "packets": [
            {
                "timestamp": 1700000000.0,
                "src_ip": "192.0.2.1",
                "dst_ip": "198.51.100.1",
                "src_port": 54321,
                "dst_port": 80,
                "protocol": "TCP",
                "length": 1500,
                "payload_hex": "...",
                "flags": {"SYN": true}
            }
        ],
        "dns_queries": [...],
        "http_requests": [...],
        "tls_handshakes": [...]
    }
    """
    filepath = Path(filepath)
    with open(filepath) as f:
        data = json.load(f)

    packets: list[Packet] = []
    for pkt in data.get("packets", []):
        payload = b""
        if "payload_hex" in pkt and pkt["payload_hex"]:
            try:
                payload = bytes.fromhex(pkt["payload_hex"])
            except ValueError:
                pass

        packets.append(Packet(
            timestamp=float(pkt["timestamp"]),
            src_ip=str(pkt["src_ip"]),
            dst_ip=str(pkt["dst_ip"]),
            src_port=int(pkt.get("src_port", 0)),
            dst_port=int(pkt.get("dst_port", 0)),
            protocol=_protocol_from_string(pkt.get("protocol", "TCP")),
            length=int(pkt.get("length", 0)),
            payload=payload,
            flags=pkt.get("flags", {}),
        ))

    return packets


def load_json_dns_queries(filepath: str | Path) -> list[dict[str, object]]:
    """Load DNS query records from JSON file."""
    filepath = Path(filepath)
    with open(filepath) as f:
        data = json.load(f)
    return list(data.get("dns_queries", []))


def load_json_http_requests(filepath: str | Path) -> list[dict[str, object]]:
    """Load HTTP request records from JSON file."""
    filepath = Path(filepath)
    with open(filepath) as f:
        data = json.load(f)
    return list(data.get("http_requests", []))


def load_json_tls_handshakes(filepath: str | Path) -> list[dict[str, object]]:
    """Load TLS handshake records from JSON file."""
    filepath = Path(filepath)
    with open(filepath) as f:
        data = json.load(f)
    return list(data.get("tls_handshakes", []))


def auto_parse(filepath: str | Path) -> tuple[
    list[Packet],
    list[dict[str, object]],
    list[dict[str, object]],
    list[dict[str, object]],
]:
    """Auto-detect file format and parse accordingly.

    Returns:
        Tuple of (packets, dns_queries_raw, http_requests_raw, tls_handshakes_raw).
    """
    filepath = Path(filepath)

    if filepath.suffix == ".json":
        packets = parse_json_packets(filepath)
        dns_raw = load_json_dns_queries(filepath)
        http_raw = load_json_http_requests(filepath)
        tls_raw = load_json_tls_handshakes(filepath)
        return packets, dns_raw, http_raw, tls_raw

    # Try PCAP format
    try:
        packets = parse_pcap_file(filepath)
        return packets, [], [], []
    except (ValueError, struct.error) as exc:
        raise ValueError(
            f"Could not parse '{filepath}': not a valid PCAP or JSON file. {exc}"
        ) from exc
