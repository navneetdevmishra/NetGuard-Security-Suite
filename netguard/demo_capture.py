"""Pure-Python synthetic PCAP capture generator for testing and live demonstrations."""

from __future__ import annotations

import socket
import struct
import time
from pathlib import Path

from .pcap_parser import LINKTYPE_ETHERNET, PCAP_MAGIC_LE_US


def _encode_dns_query(domain: str, txid: int = 0x1A2B) -> bytes:
    """Build a minimal standard UDP DNS A-record query payload."""
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(part)]) + part.encode("ascii") for part in domain.split(".") if part)
    question = labels + b"\x00" + struct.pack("!HH", 1, 1)
    return header + question


def _wrap_ethernet_ipv4(src_ip: str, dst_ip: str, proto: int, l4_payload: bytes) -> bytes:
    """Wrap an L4 segment inside Ethernet II + IPv4 headers."""
    total_len = 20 + len(l4_payload)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        0x1234,
        0x4000,
        64,
        proto,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    eth_header = b"\xaa\xbb\xcc\xdd\xee\x01\x11\x22\x33\x44\x55\x02\x08\x00"
    return eth_header + ip_header + l4_payload


def _tcp_frame(src_ip: str, dst_ip: str, src_port: int, dst_port: int, flags: int, payload: bytes = b"") -> bytes:
    """Create an Ethernet/IPv4/TCP frame."""
    tcp_header = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        1000,
        0,
        0x50,
        flags,
        65535,
        0,
        0,
    )
    return _wrap_ethernet_ipv4(src_ip, dst_ip, 6, tcp_header + payload)


def _udp_frame(src_ip: str, dst_ip: str, src_port: int, dst_port: int, payload: bytes) -> bytes:
    """Create an Ethernet/IPv4/UDP frame."""
    udp_header = struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0)
    return _wrap_ethernet_ipv4(src_ip, dst_ip, 17, udp_header + payload)


def _icmp_echo_frame(src_ip: str, dst_ip: str, seq: int) -> bytes:
    """Create an Ethernet/IPv4/ICMP echo request frame."""
    icmp_header = struct.pack("!BBHHH", 8, 0, 0, 1, seq) + b"netguard-ping"
    return _wrap_ethernet_ipv4(src_ip, dst_ip, 1, icmp_header)


def build_demo_pcap_bytes() -> bytes:
    """Generate a realistic multi-scenario PCAP binary buffer in memory."""
    base_ts = int(time.time()) - 120
    records: list[tuple[float, bytes]] = []
    t = float(base_ts)

    # 1. Normal developer & web HTTPS traffic
    for i, domain in enumerate(("github.com", "pypi.org", "docs.python.org")):
        records.append((t, _udp_frame("192.168.1.10", "8.8.8.8", 51000 + i, 53, _encode_dns_query(domain, 100 + i))))
        t += 0.2
        records.append((t, _tcp_frame("192.168.1.10", "140.82.121.4", 52000 + i, 443, 0x02)))
        t += 0.05
        records.append((t, _tcp_frame("140.82.121.4", "192.168.1.10", 443, 52000 + i, 0x12)))
        t += 0.05
        records.append((t, _tcp_frame("192.168.1.10", "140.82.121.4", 52000 + i, 443, 0x18, b"GET / HTTP/1.1\r\n")))
        t += 0.3

    # 2. ICMP health checks
    for seq in range(1, 5):
        records.append((t, _icmp_echo_frame("192.168.1.12", "10.0.0.1", seq)))
        t += 0.25

    # 3. Vertical SYN Port Scan against internal server 10.0.0.15
    for port in range(20, 36):
        records.append((t, _tcp_frame("192.168.1.50", "10.0.0.15", 45000 + port, port, 0x02)))
        t += 0.08

    # 4. Horizontal SSH sweep across internal subnet
    for host_octet in range(10, 17):
        records.append((t, _tcp_frame("192.168.1.88", f"10.0.1.{host_octet}", 49100 + host_octet, 22, 0x02)))
        t += 0.1

    # 5. Cleartext / High-risk service exposure (Telnet & SMB)
    records.append((t, _tcp_frame("192.168.1.25", "10.0.0.20", 53011, 23, 0x18, b"login: admin\r\n")))
    t += 0.4
    records.append((t, _tcp_frame("192.168.1.25", "10.0.0.22", 53012, 445, 0x18, b"SMB2-NEGOTIATE")))
    t += 0.4

    # 6. High-entropy DNS tunneling probe
    suspicious_domains = (
        "a8f3k9m2p7q4z1x6v5b8n3w0t2y9c4r7.c2.telemetry-sync.test",
        "9q2w7e4r8t1y5u3i6o0p2a4s6d8f1g3h.c2.telemetry-sync.test",
    )
    for idx, dom in enumerate(suspicious_domains):
        records.append((t, _udp_frame("192.168.1.60", "8.8.8.8", 60100 + idx, 53, _encode_dns_query(dom, 900 + idx))))
        t += 0.3

    # 7. Outbound data exfiltration spike to external IP
    chunk = b"X" * 1200
    for seq_num in range(10):
        records.append((t, _tcp_frame("192.168.1.77", "45.33.32.156", 54444, 8443, 0x18, chunk)))
        t += 0.15

    global_header = struct.pack("<IHHiIII", PCAP_MAGIC_LE_US, 2, 4, 0, 0, 65535, LINKTYPE_ETHERNET)
    chunks = [global_header]
    for ts, frame in records:
        sec = int(ts)
        usec = int((ts - sec) * 1_000_000)
        pkt_hdr = struct.pack("<IIII", sec, usec, len(frame), len(frame))
        chunks.append(pkt_hdr + frame)
    return b"".join(chunks)


def write_demo_pcap(destination: Path) -> Path:
    """Write the synthetic demo PCAP file to disk and return its path."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(build_demo_pcap_bytes())
    return destination
