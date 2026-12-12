"""Comprehensive unit and HTTP integration tests for NetGuard Security Suite."""

from __future__ import annotations

import base64
import json
import socket
import struct
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from netguard.demo_capture import build_demo_pcap_bytes, write_demo_pcap
from netguard.pcap_parser import LINKTYPE_RAW, PCAP_MAGIC_LE_US, parse_pcap_bytes
from netguard.port_auditor import audit_host
from netguard.server import NetGuardServer
from netguard.storage import AuditStore, render_html_report
from netguard.threat_engine import analyze_capture, shannon_entropy


class PcapAndThreatEngineTests(unittest.TestCase):
    """Validate binary PCAP decoding and threat detection rules."""

    def test_demo_pcap_parsing_and_all_rules(self) -> None:
        raw = build_demo_pcap_bytes()
        summary = parse_pcap_bytes(raw, filename="demo.pcap")

        self.assertGreater(summary.total_packets, 35)
        self.assertIn("TCP", summary.protocol_counts)
        self.assertIn("UDP", summary.protocol_counts)
        self.assertIn("ICMP", summary.protocol_counts)
        self.assertGreaterEqual(len(summary.dns_queries), 5)

        audit = analyze_capture(summary)
        rule_ids = {alert["rule_id"] for alert in audit["alerts"]}
        self.assertTrue({"NG-001", "NG-002", "NG-003", "NG-004", "NG-005", "NG-006"}.issubset(rule_ids))
        self.assertGreaterEqual(audit["risk_score"], 75)
        self.assertEqual(audit["risk_grade"], "CRITICAL")

    def test_big_endian_raw_ip_capture(self) -> None:
        # Construct big-endian PCAP with LINKTYPE_RAW containing one UDP packet
        udp = struct.pack("!HHHH", 50000, 8080, 12, 0) + b"ping"
        ip = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            20 + len(udp),
            1,
            0,
            64,
            17,
            0,
            socket.inet_aton("10.10.10.2"),
            socket.inet_aton("10.10.10.3"),
        )
        frame = ip + udp
        ghdr = struct.pack(">IHHiIII", PCAP_MAGIC_LE_US, 2, 4, 0, 0, 65535, LINKTYPE_RAW)
        phdr = struct.pack(">IIII", 1700000000, 250000, len(frame), len(frame))
        summary = parse_pcap_bytes(ghdr + phdr + frame, filename="raw_be.pcap")

        self.assertEqual(summary.total_packets, 1)
        self.assertEqual(summary.protocol_counts.get("UDP"), 1)
        self.assertEqual(summary.packets[0].dst_port, 8080)

    def test_invalid_and_truncated_pcap_handling(self) -> None:
        with self.assertRaises(ValueError):
            parse_pcap_bytes(b"short")
        with self.assertRaises(ValueError):
            parse_pcap_bytes(b"\x00\x00\x00\x00" + b"\x00" * 20)

        valid = build_demo_pcap_bytes()
        truncated = valid[:-10]
        summary = parse_pcap_bytes(truncated, filename="truncated.pcap")
        self.assertTrue(summary.warnings)

    def test_shannon_entropy_distinguishes_dga_from_normal(self) -> None:
        normal = shannon_entropy("github")
        high_entropy = shannon_entropy("a8f3k9m2p7q4z1x6v5b8n3w0t2y9c4r7")
        self.assertLess(normal, 3.0)
        self.assertGreater(high_entropy, 4.0)


class PortAuditorAndStorageTests(unittest.TestCase):
    """Validate safe TCP port scanning, SQLite storage, and XSS-safe reporting."""

    def test_port_auditor_detects_open_and_closed_ports(self) -> None:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        open_port = listener.getsockname()[1]

        # Find an unused ephemeral port by binding and closing immediately
        temp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        temp_sock.bind(("127.0.0.1", 0))
        closed_port = temp_sock.getsockname()[1]
        temp_sock.close()

        try:
            report = audit_host("127.0.0.1", ports=[open_port, closed_port], timeout=0.2)
            by_port = {item["port"]: item for item in report["all_ports"]}
            self.assertEqual(by_port[open_port]["state"], "OPEN")
            self.assertEqual(by_port[closed_port]["state"], "CLOSED")
            self.assertEqual(report["open_count"], 1)
        finally:
            listener.close()

    def test_port_auditor_rejects_invalid_ports(self) -> None:
        with self.assertRaises(ValueError):
            audit_host("127.0.0.1", ports=[70000])

    def test_storage_crud_and_html_escaping(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = AuditStore(Path(tmp) / "test.db")
            saved = store.save_report(
                {
                    "kind": "pcap_audit",
                    "target": "<script>alert(1)</script>.pcap",
                    "risk_score": 40,
                    "risk_grade": "ELEVATED",
                    "alerts": [
                        {
                            "rule_id": "NG-001",
                            "severity": "HIGH",
                            "title": "Scan <b>Alert</b>",
                            "source": "1.2.3.4",
                            "target": "5.6.7.8",
                            "evidence": "test <img src=x onerror=alert(1)>",
                        }
                    ],
                    "summary": {"total_packets": 1, "total_bytes": 64, "protocol_counts": {"TCP": 1}},
                }
            )
            report_id = saved["id"]
            self.assertEqual(len(store.list_reports()), 1)
            fetched = store.get_report(report_id)
            self.assertIsNotNone(fetched)

            rendered = render_html_report(fetched)  # type: ignore[arg-type]
            self.assertNotIn("<script>alert(1)</script>", rendered)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", rendered)

            self.assertTrue(store.delete_report(report_id))
            self.assertIsNone(store.get_report(report_id))


class HttpServerIntegrationTests(unittest.TestCase):
    """End-to-end tests against a live local ThreadingHTTPServer instance."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.server = NetGuardServer(
            host="127.0.0.1",
            port=0,
            db_path=Path(self._tmpdir.name) / "api.db",
            quiet=True,
        )
        self.server.start(background=True)

    def tearDown(self) -> None:
        self.server.stop()
        self._tmpdir.cleanup()

    def _request(self, path: str, method: str = "GET", body: bytes | None = None, headers: dict[str, str] | None = None):
        req = urllib.request.Request(f"{self.server.url}{path}", data=body, method=method, headers=headers or {})
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.headers, resp.read()

    def test_full_api_and_static_workflow(self) -> None:
        status, _, html_bytes = self._request("/")
        self.assertEqual(status, 200)
        self.assertIn(b"NetGuard Security Suite", html_bytes)

        status, _, health_raw = self._request("/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(health_raw)["status"], "ok")

        # Run demo capture endpoint
        status, _, demo_raw = self._request("/api/analyze/demo", method="POST", body=b"")
        self.assertEqual(status, 201)
        demo_report = json.loads(demo_raw)
        demo_id = demo_report["id"]
        self.assertGreater(demo_report["alert_count"], 0)

        # Upload raw PCAP binary
        with tempfile.TemporaryDirectory() as pcap_dir:
            pcap_path = write_demo_pcap(Path(pcap_dir) / "sample.pcap")
            raw_bytes = pcap_path.read_bytes()

        status, _, upload_raw = self._request(
            "/api/analyze/upload",
            method="POST",
            body=raw_bytes,
            headers={"Content-Type": "application/octet-stream", "X-Filename": "sample.pcap"},
        )
        self.assertEqual(status, 201)
        self.assertEqual(json.loads(upload_raw)["target"], "sample.pcap")

        # Upload base64 JSON PCAP
        b64_payload = json.dumps({"filename": "b64.pcap", "data_b64": base64.b64encode(raw_bytes).decode("ascii")}).encode()
        status, _, b64_raw = self._request(
            "/api/analyze/upload",
            method="POST",
            body=b64_payload,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 201)
        self.assertEqual(json.loads(b64_raw)["target"], "b64.pcap")

        # Run safe port scan against the active NetGuard port
        scan_payload = json.dumps({"host": "127.0.0.1", "ports": [self.server.port]}).encode()
        status, _, scan_raw = self._request(
            "/api/scan",
            method="POST",
            body=scan_payload,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 201)
        self.assertEqual(json.loads(scan_raw)["open_count"], 1)

        # List, export HTML, and delete report
        status, _, list_raw = self._request("/api/reports")
        self.assertEqual(status, 200)
        self.assertGreaterEqual(len(json.loads(list_raw)["reports"]), 4)

        status, headers, export_html = self._request(f"/api/reports/{demo_id}/export?format=html")
        self.assertEqual(status, 200)
        self.assertIn("text/html", headers.get("Content-Type", ""))
        self.assertIn(b"NetGuard Security Audit Report", export_html)

        status, _, _ = self._request(f"/api/reports/{demo_id}", method="DELETE")
        self.assertEqual(status, 200)

        # Ensure path traversal is rejected
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._request("/static/../__init__.py")
        self.assertIn(ctx.exception.code, (403, 404))


if __name__ == "__main__":
    unittest.main()
