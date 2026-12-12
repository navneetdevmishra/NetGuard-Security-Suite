"""Pure-Python binary libpcap parser for Ethernet, IPv4, TCP, UDP, ICMP, and DNS traffic."""

from __future__ import annotations

import ipaddress
import socket
import struct
from dataclasses import dataclass, field
from typing import Any

PCAP_MAGIC_LE_US = 0xA1B2C3D4
PCAP_MAGIC_BE_US = 0xD4C3B2A1
PCAP_MAGIC_LE_NS = 0xA1B23C4D
PCAP_MAGIC_BE_NS = 0x4D3CB2A1

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_VLAN = 0x8100
ETHERTYPE_IPV6 = 0x86DD

PROTO_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP"}


@dataclass
class PacketRecord:
    """Normalized metadata extracted from a single network packet."""

    index: int
    timestamp: float
    length: int
    protocol: str
    src_ip: str
    dst_ip: str
    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags: list[str] = field(default_factory=list)
    dns_query: str | None = None
    payload_size: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Serialize packet record for JSON API responses."""
        return {
            "index": self.index,
            "timestamp": round(self.timestamp, 6),
            "length": self.length,
            "protocol": self.protocol,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "tcp_flags": self.tcp_flags,
            "dns_query": self.dns_query,
            "payload_size": self.payload_size,
        }


@dataclass
class FlowSummary:
    """Aggregated 5-tuple unidirectional flow statistics."""

    src_ip: str
    dst_ip: str
    src_port: int | None
    dst_port: int | None
    protocol: str
    packets: int = 0
    bytes: int = 0
    syn_count: int = 0
    ack_count: int = 0
    rst_count: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        """Serialize flow summary to dictionary."""
        return {
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "packets": self.packets,
            "bytes": self.bytes,
            "syn_count": self.syn_count,
            "ack_count": self.ack_count,
            "rst_count": self.rst_count,
            "duration_sec": round(max(0.0, self.last_seen - self.first_seen), 4),
        }


@dataclass
class CaptureSummary:
    """Complete parsed representation of a PCAP capture file."""

    filename: str
    total_packets: int
    total_bytes: int
    duration_seconds: float
    protocol_counts: dict[str, int]
    packets: list[PacketRecord]
    flows: list[FlowSummary]
    dns_queries: list[dict[str, Any]]
    warnings: list[str] = field(default_factory=list)

    def to_dict(self, packet_limit: int = 200) -> dict[str, Any]:
        """Serialize capture summary with bounded packet preview for UI rendering."""
        return {
            "filename": self.filename,
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "duration_seconds": round(self.duration_seconds, 4),
            "protocol_counts": self.protocol_counts,
            "unique_flows": len(self.flows),
            "flows": [f.to_dict() for f in self.flows[:100]],
            "dns_queries": self.dns_queries[:100],
            "packets": [p.to_dict() for p in self.packets[:packet_limit]],
            "warnings": self.warnings,
        }


def _detect_endianness(magic_bytes: bytes) -> tuple[str, float]:
    """Return struct endian prefix and sub-second divisor for 4-byte libpcap magic."""
    if magic_bytes == b"\xd4\xc3\xb2\xa1":
        return "<", 1_000_000.0
    if magic_bytes == b"\xa1\xb2\xc3\xd4":
        return ">", 1_000_000.0
    if magic_bytes == b"\x4d\x3c\xb2\xa1":
        return "<", 1_000_000_000.0
    if magic_bytes == b"\xa1\xb2\x3c\x4d":
        return ">", 1_000_000_000.0
    raise ValueError(f"Unsupported or invalid PCAP magic header: 0x{magic_bytes.hex()}")


def _decode_tcp_flags(flags_byte: int) -> list[str]:
    """Decode standard TCP control flags byte into ordered flag names."""
    flag_bits = (
        (0x02, "SYN"),
        (0x10, "ACK"),
        (0x01, "FIN"),
        (0x04, "RST"),
        (0x08, "PSH"),
        (0x20, "URG"),
    )
    return [name for mask, name in flag_bits if flags_byte & mask]


def _decode_dns_name(payload: bytes, offset: int, max_jumps: int = 10) -> tuple[str, int]:
    """Safely parse a DNS QNAME supporting label compression with cycle protection."""
    labels: list[str] = []
    pos = offset
    next_offset = offset
    jumped = False
    jumps = 0

    while pos < len(payload):
        length = payload[pos]
        if length == 0:
            if not jumped:
                next_offset = pos + 1
            break

        # Pointer compression starts with top two bits set (0xC0)
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(payload) or jumps >= max_jumps:
                return "", len(payload)
            pointer = ((length & 0x3F) << 8) | payload[pos + 1]
            if not jumped:
                next_offset = pos + 2
            pos = pointer
            jumped = True
            jumps += 1
            continue

        pos += 1
        if pos + length > len(payload):
            break
        label_bytes = payload[pos : pos + length]
        labels.append(label_bytes.decode("ascii", errors="replace"))
        pos += length
        if not jumped:
            next_offset = pos

    return ".".join(labels), next_offset


def _extract_dns_query(udp_or_tcp_payload: bytes, is_tcp: bool = False) -> str | None:
    """Extract queried domain name from a DNS request packet if valid."""
    payload = udp_or_tcp_payload[2:] if is_tcp and len(udp_or_tcp_payload) > 2 else udp_or_tcp_payload
    if len(payload) < 12:
        return None
    _txid, flags, qdcount, _ancount, _nscount, _arcount = struct.unpack("!HHHHHH", payload[:12])
    is_response = bool(flags & 0x8000)
    if is_response or qdcount == 0:
        return None
    qname, _ = _decode_dns_name(payload, 12)
    return qname.lower() if qname else None


def _unwrap_link_layer(frame: bytes, link_type: int) -> tuple[int, bytes] | None:
    """Return (ethertype, network_payload) from Ethernet or Raw IP frames."""
    if link_type == LINKTYPE_RAW:
        return ETHERTYPE_IPV4, frame
    if link_type != LINKTYPE_ETHERNET or len(frame) < 14:
        return None

    ethertype = struct.unpack("!H", frame[12:14])[0]
    offset = 14
    if ethertype == ETHERTYPE_VLAN:
        if len(frame) < 18:
            return None
        ethertype = struct.unpack("!H", frame[16:18])[0]
        offset = 18
    return ethertype, frame[offset:]


def _parse_ipv4_packet(index: int, timestamp: float, raw_len: int, ip_bytes: bytes) -> PacketRecord | None:
    """Parse IPv4 packet and inner L4 protocol metadata."""
    if len(ip_bytes) < 20:
        return None

    version_ihl = ip_bytes[0]
    version = version_ihl >> 4
    ihl = (version_ihl & 0x0F) * 4
    if version != 4 or ihl < 20 or len(ip_bytes) < ihl:
        return None

    total_len = struct.unpack("!H", ip_bytes[2:4])[0]
    proto_num = ip_bytes[9]
    src_ip = socket.inet_ntoa(ip_bytes[12:16])
    dst_ip = socket.inet_ntoa(ip_bytes[16:20])
    proto_name = PROTO_NAMES.get(proto_num, f"IP-{proto_num}")

    # Clamp L4 slice to declared IP total length when frame has trailing Ethernet padding
    effective_end = min(len(ip_bytes), total_len) if total_len >= ihl else len(ip_bytes)
    l4_bytes = ip_bytes[ihl:effective_end]

    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags: list[str] = []
    dns_query: str | None = None
    payload_size = len(l4_bytes)

    if proto_num == 6 and len(l4_bytes) >= 20:
        src_port, dst_port = struct.unpack("!HH", l4_bytes[:4])
        data_offset = (l4_bytes[12] >> 4) * 4
        if data_offset >= 20 and len(l4_bytes) >= data_offset:
            tcp_flags = _decode_tcp_flags(l4_bytes[13])
            app_payload = l4_bytes[data_offset:]
            payload_size = len(app_payload)
            if 53 in (src_port, dst_port):
                dns_query = _extract_dns_query(app_payload, is_tcp=True)
    elif proto_num == 17 and len(l4_bytes) >= 8:
        src_port, dst_port, _udp_len, _checksum = struct.unpack("!HHHH", l4_bytes[:8])
        app_payload = l4_bytes[8:]
        payload_size = len(app_payload)
        if 53 in (src_port, dst_port):
            dns_query = _extract_dns_query(app_payload, is_tcp=False)

    return PacketRecord(
        index=index,
        timestamp=timestamp,
        length=raw_len,
        protocol=proto_name,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        tcp_flags=tcp_flags,
        dns_query=dns_query,
        payload_size=payload_size,
    )


def parse_pcap_bytes(data: bytes, filename: str = "capture.pcap") -> CaptureSummary:
    """Parse binary libpcap bytes into normalized packets, flows, and DNS queries."""
    if len(data) < 24:
        raise ValueError("File is too small to be a valid libpcap capture (minimum 24 bytes).")

    endian, subsec_div = _detect_endianness(data[:4])

    _ver_maj, _ver_min, _thiszone, _sigfigs, _snaplen, network = struct.unpack(
        f"{endian}HHIIII", data[4:24]
    )

    warnings: list[str] = []
    if network not in (LINKTYPE_ETHERNET, LINKTYPE_RAW):
        raise ValueError(f"Unsupported PCAP link-layer type: {network} (supported: Ethernet=1, RawIP=101)")

    offset = 24
    pkt_index = 0
    total_bytes = 0
    protocol_counts: dict[str, int] = {}
    packets: list[PacketRecord] = []
    flows_map: dict[tuple[str, str, int | None, int | None, str], FlowSummary] = {}
    dns_queries: list[dict[str, Any]] = []
    first_ts: float | None = None
    last_ts: float | None = None

    while offset + 16 <= len(data):
        ts_sec, ts_sub, incl_len, orig_len = struct.unpack(f"{endian}IIII", data[offset : offset + 16])
        offset += 16
        if offset + incl_len > len(data):
            warnings.append(f"Truncated trailing packet at byte offset {offset}; parsed {pkt_index} packets.")
            break

        frame = data[offset : offset + incl_len]
        offset += incl_len
        pkt_index += 1
        timestamp = ts_sec + (ts_sub / subsec_div)
        first_ts = timestamp if first_ts is None else min(first_ts, timestamp)
        last_ts = timestamp if last_ts is None else max(last_ts, timestamp)
        total_bytes += orig_len

        unwrapped = _unwrap_link_layer(frame, network)
        if unwrapped is None:
            protocol_counts["OTHER"] = protocol_counts.get("OTHER", 0) + 1
            continue

        ethertype, l3_bytes = unwrapped
        if ethertype == ETHERTYPE_IPV6:
            protocol_counts["IPv6"] = protocol_counts.get("IPv6", 0) + 1
            continue
        if ethertype != ETHERTYPE_IPV4:
            protocol_counts["NON-IP"] = protocol_counts.get("NON-IP", 0) + 1
            continue

        record = _parse_ipv4_packet(pkt_index, timestamp, orig_len, l3_bytes)
        if record is None:
            protocol_counts["MALFORMED"] = protocol_counts.get("MALFORMED", 0) + 1
            continue

        protocol_counts[record.protocol] = protocol_counts.get(record.protocol, 0) + 1
        packets.append(record)

        flow_key = (record.src_ip, record.dst_ip, record.src_port, record.dst_port, record.protocol)
        flow = flows_map.get(flow_key)
        if flow is None:
            flow = FlowSummary(
                src_ip=record.src_ip,
                dst_ip=record.dst_ip,
                src_port=record.src_port,
                dst_port=record.dst_port,
                protocol=record.protocol,
                first_seen=record.timestamp,
                last_seen=record.timestamp,
            )
            flows_map[flow_key] = flow

        flow.packets += 1
        flow.bytes += record.length
        flow.last_seen = max(flow.last_seen, record.timestamp)
        if "SYN" in record.tcp_flags and "ACK" not in record.tcp_flags:
            flow.syn_count += 1
        if "ACK" in record.tcp_flags:
            flow.ack_count += 1
        if "RST" in record.tcp_flags:
            flow.rst_count += 1

        if record.dns_query:
            dns_queries.append(
                {
                    "packet_index": record.index,
                    "timestamp": round(record.timestamp, 4),
                    "src_ip": record.src_ip,
                    "dst_ip": record.dst_ip,
                    "domain": record.dns_query,
                }
            )

    flows = sorted(flows_map.values(), key=lambda item: (item.bytes, item.packets), reverse=True)
    duration = (last_ts - first_ts) if (first_ts is not None and last_ts is not None) else 0.0

    return CaptureSummary(
        filename=filename,
        total_packets=pkt_index,
        total_bytes=total_bytes,
        duration_seconds=max(0.0, duration),
        protocol_counts=protocol_counts,
        packets=packets,
        flows=flows,
        dns_queries=dns_queries,
        warnings=warnings,
    )


def is_private_ip(ip_str: str) -> bool:
    """Return True if IP address belongs to private, loopback, or link-local ranges."""
    try:
        addr = ipaddress.ip_address(ip_str)
        return addr.is_private or addr.is_loopback or addr.is_link_local
    except ValueError:
        return False
