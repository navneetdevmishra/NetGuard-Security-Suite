"""Rule-based network anomaly detection engine with Shannon entropy analysis."""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Any

from .pcap_parser import CaptureSummary, is_private_ip

HIGH_RISK_PORTS = {
    21: ("FTP", "Cleartext file transfer protocol exposes credentials."),
    23: ("Telnet", "Unencrypted remote shell allows trivial credential sniffing."),
    445: ("SMB", "File sharing service is frequently targeted for lateral movement."),
    1433: ("MSSQL", "Direct database traffic should stay restricted to trusted subnets."),
    3389: ("RDP", "Exposed Remote Desktop increases brute-force and exploit risk."),
    6379: ("Redis", "Unauthenticated in-memory store should never be broadly reachable."),
}

SEVERITY_WEIGHTS = {"CRITICAL": 30, "HIGH": 20, "MEDIUM": 12, "LOW": 5}


@dataclass
class SecurityAlert:
    """Single explainable anomaly finding emitted by the rule engine."""

    rule_id: str
    title: str
    severity: str
    category: str
    source: str
    target: str
    evidence: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize alert for JSON responses and reporting."""
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "source": self.source,
            "target": self.target,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy (bits per character) for DNS subdomain inspection."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _risk_grade(score: int) -> str:
    """Map numeric risk score (0-100) to human-readable severity tier."""
    if score >= 75:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "ELEVATED"
    return "HEALTHY"


def _detect_port_scans(summary: CaptureSummary) -> list[SecurityAlert]:
    """Detect vertical port scans and horizontal host sweeps."""
    alerts: list[SecurityAlert] = []
    pair_ports: dict[tuple[str, str], set[int]] = defaultdict(set)
    sweep_hosts: dict[tuple[str, int], set[str]] = defaultdict(set)

    for pkt in summary.packets:
        if pkt.protocol != "TCP" or pkt.dst_port is None:
            continue
        pair_ports[(pkt.src_ip, pkt.dst_ip)].add(pkt.dst_port)
        if "SYN" in pkt.tcp_flags and "ACK" not in pkt.tcp_flags:
            sweep_hosts[(pkt.src_ip, pkt.dst_port)].add(pkt.dst_ip)

    for (src_ip, dst_ip), ports in pair_ports.items():
        if len(ports) >= 10:
            sample_ports = ", ".join(str(p) for p in sorted(ports)[:8])
            alerts.append(
                SecurityAlert(
                    rule_id="NG-001",
                    title="Vertical TCP Port Scan Detected",
                    severity="HIGH",
                    category="Reconnaissance",
                    source=src_ip,
                    target=dst_ip,
                    evidence=f"Probed {len(ports)} distinct ports on {dst_ip} (e.g., {sample_ports}).",
                    remediation="Block scanning host via host firewall and inspect target exposed services.",
                )
            )

    for (src_ip, dst_port), hosts in sweep_hosts.items():
        if len(hosts) >= 5:
            alerts.append(
                SecurityAlert(
                    rule_id="NG-002",
                    title="Horizontal Network Host Sweep",
                    severity="HIGH",
                    category="Reconnaissance",
                    source=src_ip,
                    target=f"*:{dst_port}",
                    evidence=f"Sent SYN probes to port {dst_port} across {len(hosts)} distinct targets.",
                    remediation="Investigate source host for automated network discovery or worm propagation.",
                )
            )

    return alerts


def _detect_high_risk_ports(summary: CaptureSummary) -> list[SecurityAlert]:
    """Flag flows targeting insecure or sensitive infrastructure ports."""
    alerts: list[SecurityAlert] = []
    seen: set[tuple[str, str, int]] = set()

    for flow in summary.flows:
        port = flow.dst_port
        if port not in HIGH_RISK_PORTS:
            continue
        key = (flow.src_ip, flow.dst_ip, port)
        if key in seen:
            continue
        seen.add(key)
        svc_name, reason = HIGH_RISK_PORTS[port]
        alerts.append(
            SecurityAlert(
                rule_id="NG-003",
                title=f"High-Risk Service Traffic ({svc_name} / Port {port})",
                severity="MEDIUM",
                category="Insecure Protocol",
                source=flow.src_ip,
                target=f"{flow.dst_ip}:{port}",
                evidence=f"{flow.packets} packets ({flow.bytes} bytes) observed on {svc_name} port {port}. {reason}",
                remediation=f"Disable or restrict {svc_name} (port {port}) and migrate to encrypted alternatives.",
            )
        )
    return alerts


def _detect_dns_anomalies(summary: CaptureSummary) -> list[SecurityAlert]:
    """Identify potential DNS tunneling via subdomain length and Shannon entropy."""
    alerts: list[SecurityAlert] = []
    flagged: set[tuple[str, str]] = set()

    for query in summary.dns_queries:
        domain = query["domain"]
        src_ip = query["src_ip"]
        left_label = domain.split(".", 1)[0]
        entropy = shannon_entropy(left_label)
        if (len(left_label) >= 24 and entropy >= 3.6) or len(domain) >= 60:
            key = (src_ip, domain)
            if key in flagged:
                continue
            flagged.add(key)
            alerts.append(
                SecurityAlert(
                    rule_id="NG-004",
                    title="Potential DNS Tunneling / DGA Query",
                    severity="CRITICAL",
                    category="Command & Control",
                    source=src_ip,
                    target=domain,
                    evidence=f"Subdomain length={len(left_label)}, Shannon entropy={entropy:.2f} bits/char.",
                    remediation="Inspect source endpoint for covert DNS tunneling clients and sinkhole suspicious domain.",
                )
            )
    return alerts


def _detect_syn_bursts(summary: CaptureSummary) -> list[SecurityAlert]:
    """Detect half-open SYN floods without matching ACK handshakes."""
    alerts: list[SecurityAlert] = []
    syn_by_target: dict[tuple[str, str], tuple[int, int]] = defaultdict(lambda: (0, 0))

    for flow in summary.flows:
        if flow.protocol != "TCP":
            continue
        syns, acks = syn_by_target[(flow.src_ip, flow.dst_ip)]
        syn_by_target[(flow.src_ip, flow.dst_ip)] = (syns + flow.syn_count, acks + flow.ack_count)

    for (src_ip, dst_ip), (syns, acks) in syn_by_target.items():
        if syns >= 12 and syns >= max(acks, 1) * 5:
            alerts.append(
                SecurityAlert(
                    rule_id="NG-005",
                    title="Half-Open TCP SYN Burst",
                    severity="HIGH",
                    category="Denial of Service",
                    source=src_ip,
                    target=dst_ip,
                    evidence=f"Observed {syns} SYN packets vs only {acks} ACK responses.",
                    remediation="Enable SYN cookies on target server and rate-limit incoming SYN packets.",
                )
            )
    return alerts


def _detect_outbound_spikes(summary: CaptureSummary) -> list[SecurityAlert]:
    """Flag unusually large outbound transfers to external public IP addresses."""
    alerts: list[SecurityAlert] = []
    outbound_bytes: dict[tuple[str, str], int] = defaultdict(int)
    inbound_bytes: dict[tuple[str, str], int] = defaultdict(int)

    for flow in summary.flows:
        if is_private_ip(flow.src_ip) and not is_private_ip(flow.dst_ip):
            outbound_bytes[(flow.src_ip, flow.dst_ip)] += flow.bytes
        elif not is_private_ip(flow.src_ip) and is_private_ip(flow.dst_ip):
            inbound_bytes[(flow.dst_ip, flow.src_ip)] += flow.bytes

    for (src_ip, dst_ip), out_total in outbound_bytes.items():
        in_total = inbound_bytes.get((src_ip, dst_ip), 0)
        if out_total >= 8192 and out_total >= max(in_total, 1) * 8:
            alerts.append(
                SecurityAlert(
                    rule_id="NG-006",
                    title="Asymmetric Outbound Data Spike",
                    severity="HIGH",
                    category="Data Exfiltration",
                    source=src_ip,
                    target=dst_ip,
                    evidence=f"Transferred {out_total} bytes outbound vs {in_total} bytes inbound.",
                    remediation="Verify destination reputation and audit outbound process on source workstation.",
                )
            )
    return alerts


def analyze_capture(summary: CaptureSummary) -> dict[str, Any]:
    """Run all security rules against a parsed PCAP capture and compute risk posture."""
    alerts = (
        _detect_dns_anomalies(summary)
        + _detect_port_scans(summary)
        + _detect_syn_bursts(summary)
        + _detect_outbound_spikes(summary)
        + _detect_high_risk_ports(summary)
    )

    raw_score = sum(SEVERITY_WEIGHTS.get(alert.severity, 5) for alert in alerts)
    risk_score = min(100, raw_score)
    risk_grade = _risk_grade(risk_score)

    severity_counts = Counter(alert.severity for alert in alerts)
    top_talkers: dict[str, int] = defaultdict(int)
    for flow in summary.flows:
        top_talkers[flow.src_ip] += flow.bytes

    sorted_talkers = [
        {"ip": ip, "bytes": total}
        for ip, total in sorted(top_talkers.items(), key=lambda item: item[1], reverse=True)[:8]
    ]

    return {
        "kind": "pcap_audit",
        "target": summary.filename,
        "risk_score": risk_score,
        "risk_grade": risk_grade,
        "alert_count": len(alerts),
        "severity_counts": dict(severity_counts),
        "alerts": [alert.to_dict() for alert in alerts],
        "top_talkers": sorted_talkers,
        "summary": summary.to_dict(),
    }
