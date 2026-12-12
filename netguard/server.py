"""Zero-dependency ThreadingHTTPServer providing the NetGuard REST API and static Web UI."""

from __future__ import annotations

import base64
import json
import mimetypes
import re
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from . import __version__
from .demo_capture import build_demo_pcap_bytes
from .pcap_parser import parse_pcap_bytes
from .port_auditor import PRESET_PROFILES, audit_host
from .storage import AuditStore, render_html_report
from .threat_engine import analyze_capture

STATIC_DIR = Path(__file__).resolve().parent / "static"
MAX_UPLOAD_BYTES = 10 * 1024 * 1024


def _safe_filename(name: str) -> str:
    """Normalize uploaded capture filename to prevent path traversal."""
    base = Path(name).name
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base)
    return cleaned or "uploaded.pcap"


class _Handler(BaseHTTPRequestHandler):
    """HTTP request router for NetGuard dashboard assets and JSON endpoints."""

    server_version = f"NetGuard/{__version__}"

    @property
    def store(self) -> AuditStore:
        return self.server.store  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        """Silence noisy default stderr access logs during tests unless overridden."""
        if getattr(self.server, "quiet", False):
            return
        super().log_message(format, *args)

    def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _send_bytes(self, content: bytes, content_type: str, download_name: str | None = None) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        if download_name:
            self.send_header("Content-Disposition", f'attachment; filename="{download_name}"')
        self.end_headers()
        self.wfile.write(content)

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return b""
        if length > MAX_UPLOAD_BYTES:
            raise ValueError(f"Request body exceeds maximum allowed size ({MAX_UPLOAD_BYTES} bytes).")
        return self.rfile.read(length)

    def _serve_static(self, rel_path: str) -> None:
        target = (STATIC_DIR / rel_path).resolve()
        static_root = STATIC_DIR.resolve()
        if static_root not in target.parents and target != static_root:
            self._send_json({"error": "Forbidden path"}, status=HTTPStatus.FORBIDDEN)
            return
        if not target.is_file():
            self._send_json({"error": "Asset not found"}, status=HTTPStatus.NOT_FOUND)
            return
        ctype, _ = mimetypes.guess_type(str(target))
        self._send_bytes(target.read_bytes(), ctype or "application/octet-stream")

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/":
            self._serve_static("index.html")
            return
        if path.startswith("/static/"):
            self._serve_static(path[len("/static/") :])
            return
        if path == "/api/health":
            self._send_json({"status": "ok", "version": __version__, "presets": list(PRESET_PROFILES.keys())})
            return
        if path == "/api/reports":
            query = parse_qs(parsed.query)
            limit = int(query.get("limit", ["25"])[0])
            self._send_json({"reports": self.store.list_reports(limit=limit)})
            return

        match_export = re.fullmatch(r"/api/reports/(\d+)/export", path)
        if match_export:
            report_id = int(match_export.group(1))
            report = self.store.get_report(report_id)
            if report is None:
                self._send_json({"error": "Report not found"}, status=HTTPStatus.NOT_FOUND)
                return
            fmt = parse_qs(parsed.query).get("format", ["json"])[0].lower()
            if fmt == "html":
                html_doc = render_html_report(report).encode("utf-8")
                self._send_bytes(html_doc, "text/html; charset=utf-8", f"netguard_report_{report_id}.html")
                return
            json_doc = json.dumps(report, indent=2).encode("utf-8")
            self._send_bytes(json_doc, "application/json; charset=utf-8", f"netguard_report_{report_id}.json")
            return

        match_detail = re.fullmatch(r"/api/reports/(\d+)", path)
        if match_detail:
            report_id = int(match_detail.group(1))
            report = self.store.get_report(report_id)
            if report is None:
                self._send_json({"error": "Report not found"}, status=HTTPStatus.NOT_FOUND)
                return
            self._send_json(report)
            return

        self._send_json({"error": "Endpoint not found"}, status=HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        try:
            body = self._read_body()
            if path == "/api/analyze/demo":
                capture = parse_pcap_bytes(build_demo_pcap_bytes(), filename="demo_network_audit.pcap")
                report = self.store.save_report(analyze_capture(capture))
                self._send_json(report, status=HTTPStatus.CREATED)
                return

            if path == "/api/analyze/upload":
                content_type = self.headers.get("Content-Type", "")
                if "application/json" in content_type:
                    payload = json.loads(body.decode("utf-8"))
                    filename = _safe_filename(str(payload.get("filename", "upload.pcap")))
                    raw_pcap = base64.b64decode(str(payload["data_b64"]), validate=True)
                else:
                    filename = _safe_filename(self.headers.get("X-Filename", "upload.pcap"))
                    raw_pcap = body

                capture = parse_pcap_bytes(raw_pcap, filename=filename)
                report = self.store.save_report(analyze_capture(capture))
                self._send_json(report, status=HTTPStatus.CREATED)
                return

            if path == "/api/scan":
                payload = json.loads(body.decode("utf-8")) if body else {}
                host = str(payload.get("host", "127.0.0.1"))
                preset = str(payload.get("preset", "common"))
                ports = payload.get("ports")
                scan_result = audit_host(host=host, ports=ports, preset=preset)
                report = self.store.save_report(scan_result)
                self._send_json(report, status=HTTPStatus.CREATED)
                return

            self._send_json({"error": "Endpoint not found"}, status=HTTPStatus.NOT_FOUND)
        except (ValueError, KeyError, json.JSONDecodeError) as exc:
            self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)

    def do_DELETE(self) -> None:  # noqa: N802
        match_detail = re.fullmatch(r"/api/reports/(\d+)", urlparse(self.path).path)
        if not match_detail:
            self._send_json({"error": "Endpoint not found"}, status=HTTPStatus.NOT_FOUND)
            return
        report_id = int(match_detail.group(1))
        if not self.store.delete_report(report_id):
            self._send_json({"error": "Report not found"}, status=HTTPStatus.NOT_FOUND)
            return
        self._send_json({"deleted": report_id})


class NetGuardServer:
    """Managed threaded HTTP server wrapper supporting foreground and test execution."""

    def __init__(self, host: str = "127.0.0.1", port: int = 8080, db_path: Path | None = None, quiet: bool = False) -> None:
        self.host = host
        self.requested_port = port
        self.store = AuditStore(db_path or Path("data") / "netguard.db")
        self.quiet = quiet
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        if self._httpd is None:
            return self.requested_port
        return int(self._httpd.server_address[1])

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self, background: bool = True) -> None:
        """Start the HTTP server either in a daemon thread or blocking foreground mode."""
        httpd = ThreadingHTTPServer((self.host, self.requested_port), _Handler)
        httpd.store = self.store  # type: ignore[attr-defined]
        httpd.quiet = self.quiet  # type: ignore[attr-defined]
        self._httpd = httpd

        if background:
            self._thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            self._thread.start()
        else:
            try:
                httpd.serve_forever()
            finally:
                httpd.server_close()

    def stop(self) -> None:
        """Shut down the running HTTP server cleanly."""
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
