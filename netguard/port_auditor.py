"""Safe TCP port and service posture auditor for authorized local or lab targets."""

from __future__ import annotations

import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

PRESET_PROFILES: dict[str, list[int]] = {
    "common": [21, 22, 23, 25, 53, 80, 135, 139, 443, 445, 3000, 3306, 3389, 5432, 6379, 8000, 8080, 8443],
    "web": [80, 443, 3000, 4200, 5000, 5173, 8000, 8080, 8443, 8888],
    "database": [1433, 1521, 3306, 5432, 6379, 9200, 27017],
}

PORT_METADATA: dict[int, tuple[str, str, str]] = {
    21: ("FTP", "HIGH", "Cleartext authentication; prefer SFTP/FTPS."),
    22: ("SSH", "INFO", "Ensure key-based auth and disable root password login."),
    23: ("Telnet", "CRITICAL", "Unencrypted terminal protocol; disable immediately."),
    25: ("SMTP", "LOW", "Verify relay restrictions and STARTTLS enforcement."),
    53: ("DNS", "INFO", "Confirm recursion is restricted on untrusted interfaces."),
    80: ("HTTP", "LOW", "Redirect cleartext HTTP traffic to HTTPS."),
    135: ("MSRPC", "MEDIUM", "Restrict RPC endpoint mapper to internal management VLANs."),
    139: ("NetBIOS", "MEDIUM", "Legacy SMB naming service; disable if unneeded."),
    443: ("HTTPS", "SECURE", "Encrypted TLS web endpoint."),
    445: ("SMB", "HIGH", "Restrict SMB sharing strictly to trusted hosts."),
    1433: ("MSSQL", "HIGH", "Bind database ports to localhost or private subnets."),
    1521: ("Oracle DB", "HIGH", "Restrict database listener access with firewall rules."),
    3000: ("Dev Web", "INFO", "Common local web application development port."),
    3306: ("MySQL", "MEDIUM", "Avoid exposing MySQL directly outside private networks."),
    3389: ("RDP", "HIGH", "Require VPN/NLA before exposing Remote Desktop."),
    5000: ("Flask/API", "INFO", "Local API server port; place behind TLS proxy in production."),
    5432: ("PostgreSQL", "MEDIUM", "Restrict pg_hba.conf and firewall access."),
    6379: ("Redis", "CRITICAL", "Ensure password auth and localhost-only binding."),
    8000: ("HTTP Alt", "INFO", "Common Python/dev HTTP service port."),
    8080: ("HTTP Proxy/Alt", "INFO", "Verify authentication if admin console is exposed."),
    8443: ("HTTPS Alt", "SECURE", "Encrypted alternate HTTPS port."),
    9200: ("Elasticsearch", "HIGH", "Enable TLS and RBAC before network exposure."),
    27017: ("MongoDB", "HIGH", "Enable SCRAM authentication and restrict bindIp."),
}

RISK_WEIGHTS = {"CRITICAL": 30, "HIGH": 20, "MEDIUM": 12, "LOW": 5, "INFO": 2, "SECURE": 0}
MAX_PORTS_PER_SCAN = 64


def parse_ports_input(ports_arg: str | list[int] | None, preset: str = "common") -> list[int]:
    """Validate and normalize target port list from preset name or custom input."""
    if ports_arg is None or ports_arg == "":
        return list(PRESET_PROFILES.get(preset, PRESET_PROFILES["common"]))

    raw_items = ports_arg.split(",") if isinstance(ports_arg, str) else ports_arg
    parsed: list[int] = []
    for item in raw_items:
        value = int(str(item).strip())
        if not 1 <= value <= 65535:
            raise ValueError(f"Port {value} is out of valid range (1-65535).")
        if value not in parsed:
            parsed.append(value)

    if not parsed:
        raise ValueError("At least one valid TCP port must be provided.")
    if len(parsed) > MAX_PORTS_PER_SCAN:
        raise ValueError(f"Maximum {MAX_PORTS_PER_SCAN} ports allowed per scan.")
    return parsed


def _probe_port(host: str, port: int, timeout: float) -> dict[str, Any]:
    """Attempt a single TCP connect probe and return status, latency, and posture."""
    started = time.perf_counter()
    is_open = False
    banner = ""

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        if sock.connect_ex((host, port)) == 0:
            is_open = True
            # Briefly peek for greeting banners (SSH/FTP/SMTP) without sending probes
            try:
                sock.settimeout(min(0.15, timeout))
                raw = sock.recv(128)
                banner = raw.decode("utf-8", errors="replace").strip().splitlines()[0][:80] if raw else ""
            except OSError:
                banner = ""

    latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
    service, risk, advice = PORT_METADATA.get(port, ("Custom/Unknown", "INFO", "Verify service ownership."))

    return {
        "port": port,
        "state": "OPEN" if is_open else "CLOSED",
        "service": service,
        "risk": risk if is_open else "NONE",
        "latency_ms": latency_ms,
        "banner": banner,
        "advice": advice if is_open else "",
    }


def audit_host(
    host: str = "127.0.0.1",
    ports: str | list[int] | None = None,
    preset: str = "common",
    timeout: float = 0.25,
) -> dict[str, Any]:
    """Scan specified TCP ports on target host and compute host exposure posture."""
    target_host = host.strip() or "127.0.0.1"
    try:
        resolved_ip = socket.gethostbyname(target_host)
    except socket.gaierror as exc:
        raise ValueError(f"Unable to resolve target host '{target_host}': {exc}") from exc

    port_list = parse_ports_input(ports, preset=preset)
    bounded_timeout = max(0.05, min(2.0, float(timeout)))

    started_all = time.perf_counter()
    results: list[dict[str, Any]] = []
    worker_count = min(16, len(port_list))
    with ThreadPoolExecutor(max_workers=worker_count) as pool:
        futures = [pool.submit(_probe_port, resolved_ip, p, bounded_timeout) for p in port_list]
        for fut in as_completed(futures):
            results.append(fut.result())

    results.sort(key=lambda item: item["port"])
    open_ports = [item for item in results if item["state"] == "OPEN"]
    risk_score = min(100, sum(RISK_WEIGHTS.get(item["risk"], 0) for item in open_ports))

    if risk_score >= 75:
        risk_grade = "CRITICAL"
    elif risk_score >= 50:
        risk_grade = "HIGH"
    elif risk_score >= 20:
        risk_grade = "ELEVATED"
    else:
        risk_grade = "HEALTHY"

    return {
        "kind": "host_scan",
        "target": target_host,
        "resolved_ip": resolved_ip,
        "preset": preset if not ports else "custom",
        "ports_scanned": len(port_list),
        "open_count": len(open_ports),
        "duration_ms": round((time.perf_counter() - started_all) * 1000.0, 2),
        "risk_score": risk_score,
        "risk_grade": risk_grade,
        "open_ports": open_ports,
        "all_ports": results,
    }
