"""CLI entry point for NetGuard Security Suite."""

from __future__ import annotations

import argparse
import json
import webbrowser
from pathlib import Path

from .demo_capture import write_demo_pcap
from .pcap_parser import parse_pcap_bytes
from .port_auditor import audit_host
from .server import NetGuardServer
from .threat_engine import analyze_capture


def main(argv: list[str] | None = None) -> int:
    """Dispatch CLI subcommands for serving, analyzing PCAPs, and scanning ports."""
    parser = argparse.ArgumentParser(prog="netguard", description="NetGuard Network Traffic & Security Audit Suite")
    subparsers = parser.add_subparsers(dest="command")

    serve_p = subparsers.add_parser("serve", help="Launch the interactive Web UI dashboard")
    serve_p.add_argument("--host", default="127.0.0.1")
    serve_p.add_argument("--port", type=int, default=8080)
    serve_p.add_argument("--db", default="data/netguard.db")
    serve_p.add_argument("--open", action="store_true", help="Open dashboard in default browser")

    analyze_p = subparsers.add_parser("analyze", help="Analyze a PCAP capture file and print JSON summary")
    analyze_p.add_argument("pcap_file", type=Path)

    scan_p = subparsers.add_parser("scan", help="Run a safe TCP port audit against an authorized host")
    scan_p.add_argument("--host", default="127.0.0.1")
    scan_p.add_argument("--preset", default="common", choices=("common", "web", "database"))
    scan_p.add_argument("--ports", default=None, help="Comma-separated custom port list")

    demo_p = subparsers.add_parser("demo", help="Generate a sample PCAP file and print its security audit")
    demo_p.add_argument("--out", type=Path, default=Path("data/demo_network_audit.pcap"))

    args = parser.parse_args(argv)
    cmd = args.command or "serve"

    if cmd == "analyze":
        data = args.pcap_file.read_bytes()
        result = analyze_capture(parse_pcap_bytes(data, filename=args.pcap_file.name))
        print(json.dumps(result, indent=2))
        return 0

    if cmd == "scan":
        result = audit_host(host=args.host, ports=args.ports, preset=args.preset)
        print(json.dumps(result, indent=2))
        return 0

    if cmd == "demo":
        path = write_demo_pcap(args.out)
        result = analyze_capture(parse_pcap_bytes(path.read_bytes(), filename=path.name))
        print(json.dumps({"generated_file": str(path), "audit": result}, indent=2))
        return 0

    host = getattr(args, "host", "127.0.0.1")
    port = getattr(args, "port", 8080)
    db_path = Path(getattr(args, "db", "data/netguard.db"))
    srv = NetGuardServer(host=host, port=port, db_path=db_path)
    print(f"NetGuard Security Suite running at http://{host}:{port} (Ctrl+C to stop)")
    if getattr(args, "open", False):
        webbrowser.open(f"http://{host}:{port}")
    try:
        srv.start(background=False)
    except KeyboardInterrupt:
        print("\nShutting down NetGuard server...")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
