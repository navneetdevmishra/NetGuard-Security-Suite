<h1 align="center">NetGuard Security Suite</h1>

<p align="center">
  <strong>Zero-Dependency Python Network Traffic Forensics &amp; Host Exposure Auditor</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/Dependencies-Zero%20External-22C55E?style=for-the-badge" alt="Zero Dependencies">
  <img src="https://img.shields.io/badge/Database-SQLite3-003B57?style=for-the-badge&logo=sqlite&logoColor=white" alt="SQLite">
  <img src="https://img.shields.io/badge/License-MIT-blue?style=for-the-badge" alt="MIT License">
</p>

---

## Overview

**NetGuard Security Suite** is a pure-Python network security analysis platform built completely on the Python Standard Library (requiring **zero external `pip` packages** and **zero internet CDN dependencies**). It combines binary `.pcap` packet parsing, rule-based intrusion & anomaly detection, Shannon-entropy DNS tunneling inspection, an authorized TCP port & service posture auditor, SQLite audit persistence, and a dark-mode interactive Web Dashboard.

### Key Capabilities

- **Pure-Python Binary PCAP Parser (`netguard/pcap_parser.py`)**
  - Decodes standard libpcap headers (little/big endian, microsecond/nanosecond resolution), Ethernet II / 802.1Q VLAN / Raw IP frames, IPv4, TCP flags (`SYN`, `ACK`, `FIN`, `RST`, `PSH`), UDP, ICMP, and DNS query names (with safe label-compression cycle protection).
- **6-Rule Threat & Anomaly Engine (`netguard/threat_engine.py`)**
  - `NG-001` Vertical TCP Port Scan Detection
  - `NG-002` Horizontal Subnet Host Sweep Detection
  - `NG-003` High-Risk Cleartext / Infrastructure Port Exposure (`FTP`, `Telnet`, `SMB`, `RDP`, `MSSQL`, `Redis`)
  - `NG-004` DNS Tunneling / DGA Detection via **Shannon Entropy** scoring
  - `NG-005` Half-Open TCP SYN Burst Detection
  - `NG-006` Asymmetric Outbound Data Exfiltration Spike Detection
- **Authorized Host Port Auditor (`netguard/port_auditor.py`)**
  - Concurrent bounded TCP connect probes (`common`, `web`, `database`, or custom ports) with latency measurement, optional greeting banner peek, and actionable security hardening recommendations.
- **SQLite Persistence & Offline Reports (`netguard/storage.py`)**
  - Persists every PCAP audit and host scan into `data/netguard.db` with one-click **JSON** and XSS-escaped standalone **HTML** report downloads.
- **Interactive Dark-Mode Web UI + REST API (`netguard/server.py`)**
  - Drag-and-drop `.pcap` upload, 1-click built-in synthetic demo capture generator (`netguard/demo_capture.py`), live host port auditor, and audit history viewer.

---

## Project Architecture

```text
NetGuard-Security-Suite/
├── run.py                      # One-click dashboard launcher
├── requirements.txt            # Zero external runtime dependencies
├── LICENSE                     # MIT License
├── netguard/
│   ├── __init__.py
│   ├── __main__.py             # CLI entrypoint (serve, analyze, scan, demo)
│   ├── pcap_parser.py          # Binary libpcap + L2/L3/L4/DNS decoder
│   ├── demo_capture.py         # Synthetic multi-attack PCAP generator
│   ├── threat_engine.py        # Weighted anomaly rules + Shannon entropy
│   ├── port_auditor.py         # Safe TCP socket & service risk auditor
│   ├── storage.py              # SQLite persistence + HTML/JSON exporter
│   ├── server.py               # ThreadingHTTPServer REST API + static router
│   └── static/
│       ├── index.html          # Dark-mode Web Dashboard
│       ├── style.css           # Responsive cybersecurity UI styles
│       └── app.js              # Vanilla JS client & SVG bar charts
└── tests/
    └── test_netguard.py        # Unit + live HTTP API integration tests
```

---

## Quick Start

### 1. Launch the Web Dashboard

```bash
python run.py
```

Open **http://127.0.0.1:8080** in your browser and click **Run Built-In Demo Capture** (or upload your own `.pcap` file), or switch to the **Local / Host Port Auditor** tab.

### 2. CLI Commands

```bash
# Generate a sample multi-scenario PCAP and print JSON security audit
python -m netguard demo --out data/demo_network_audit.pcap

# Analyze any local .pcap file from the terminal
python -m netguard analyze data/demo_network_audit.pcap

# Run a safe TCP port audit on localhost
python -m netguard scan --host 127.0.0.1 --preset web
```

### 3. Run Automated Tests

```bash
python -m unittest discover -s tests -v
```

---

## REST API Reference

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/health` | Engine status, version, and scan presets |
| `POST` | `/api/analyze/demo` | Generate and audit built-in multi-scenario capture |
| `POST` | `/api/analyze/upload` | Upload raw binary `.pcap` or base64 JSON payload |
| `POST` | `/api/scan` | Run safe TCP port audit (`host`, `preset`, `ports`) |
| `GET` | `/api/reports` | List saved SQLite audit reports |
| `GET` | `/api/reports/<id>` | Retrieve full audit details |
| `GET` | `/api/reports/<id>/export?format=html\|json` | Export standalone HTML or JSON report |
| `DELETE` | `/api/reports/<id>` | Delete a saved report |

---

## Author

**Navneet Mishra** — [GitHub](https://github.com/navneetdevmishra)
