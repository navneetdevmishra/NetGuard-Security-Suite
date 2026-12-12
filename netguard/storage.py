"""SQLite persistence layer and XSS-safe standalone HTML report generator."""

from __future__ import annotations

import html
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class AuditStore:
    """Lightweight SQLite store for PCAP audit and host scan reports."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS reports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    kind TEXT NOT NULL,
                    target TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    risk_grade TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                )
                """
            )

    def save_report(self, report: dict[str, Any]) -> dict[str, Any]:
        """Persist an audit report and return the enriched payload with ID and timestamp."""
        created_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        enriched = dict(report)
        enriched["created_at"] = created_at

        with closing(self._connect()) as conn, conn:
            cursor = conn.execute(
                """
                INSERT INTO reports (kind, target, risk_score, risk_grade, created_at, payload_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    str(enriched.get("kind", "audit")),
                    str(enriched.get("target", "unknown")),
                    int(enriched.get("risk_score", 0)),
                    str(enriched.get("risk_grade", "HEALTHY")),
                    created_at,
                    json.dumps(enriched),
                ),
            )
            report_id = cursor.lastrowid
            enriched["id"] = report_id
            conn.execute(
                "UPDATE reports SET payload_json = ? WHERE id = ?",
                (json.dumps(enriched), report_id),
            )
        return enriched

    def list_reports(self, limit: int = 25) -> list[dict[str, Any]]:
        """Return recent audit report summaries ordered newest first."""
        with closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT id, kind, target, risk_score, risk_grade, created_at
                FROM reports
                ORDER BY id DESC
                LIMIT ?
                """,
                (max(1, min(100, int(limit))),),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_report(self, report_id: int) -> dict[str, Any] | None:
        """Fetch full report payload by ID, or None if not found."""
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT payload_json FROM reports WHERE id = ?", (report_id,)).fetchone()
        if row is None:
            return None
        return json.loads(row["payload_json"])

    def delete_report(self, report_id: int) -> bool:
        """Delete report by ID and return True if a row was removed."""
        with closing(self._connect()) as conn, conn:
            cursor = conn.execute("DELETE FROM reports WHERE id = ?", (report_id,))
            return cursor.rowcount > 0


def render_html_report(report: dict[str, Any]) -> str:
    """Render a self-contained, escaped HTML audit report suitable for offline sharing."""
    esc = html.escape
    kind = str(report.get("kind", "audit"))
    target = esc(str(report.get("target", "unknown")))
    grade = esc(str(report.get("risk_grade", "HEALTHY")))
    score = int(report.get("risk_score", 0))
    created_at = esc(str(report.get("created_at", "")))

    sections: list[str] = []
    if kind == "pcap_audit":
        summary = report.get("summary", {})
        alerts = report.get("alerts", [])
        proto_items = ", ".join(f"{esc(str(k))}: {int(v)}" for k, v in summary.get("protocol_counts", {}).items())
        sections.append(
            f"<div class='meta'><strong>Packets:</strong> {int(summary.get('total_packets', 0))} | "
            f"<strong>Bytes:</strong> {int(summary.get('total_bytes', 0))} | "
            f"<strong>Protocols:</strong> {proto_items or 'N/A'}</div>"
        )
        rows = []
        for alert in alerts:
            rows.append(
                "<tr>"
                f"<td>{esc(str(alert.get('rule_id', '')))}</td>"
                f"<td>{esc(str(alert.get('severity', '')))}</td>"
                f"<td>{esc(str(alert.get('title', '')))}</td>"
                f"<td>{esc(str(alert.get('source', '')))} &rarr; {esc(str(alert.get('target', '')))}</td>"
                f"<td>{esc(str(alert.get('evidence', '')))}</td>"
                "</tr>"
            )
        table_body = "".join(rows) or "<tr><td colspan='5'>No security alerts detected.</td></tr>"
        sections.append(
            "<h2>Detected Security Alerts</h2>"
            "<table><thead><tr><th>Rule</th><th>Severity</th><th>Title</th><th>Flow</th><th>Evidence</th></tr></thead>"
            f"<tbody>{table_body}</tbody></table>"
        )
    else:
        open_ports = report.get("open_ports", [])
        rows = []
        for entry in open_ports:
            rows.append(
                "<tr>"
                f"<td>{int(entry.get('port', 0))}</td>"
                f"<td>{esc(str(entry.get('service', '')))}</td>"
                f"<td>{esc(str(entry.get('risk', '')))}</td>"
                f"<td>{esc(str(entry.get('banner', '')))}</td>"
                f"<td>{esc(str(entry.get('advice', '')))}</td>"
                "</tr>"
            )
        table_body = "".join(rows) or "<tr><td colspan='5'>No open ports found in scanned range.</td></tr>"
        sections.append(
            "<h2>Open TCP Ports</h2>"
            "<table><thead><tr><th>Port</th><th>Service</th><th>Risk</th><th>Banner</th><th>Recommendation</th></tr></thead>"
            f"<tbody>{table_body}</tbody></table>"
        )

    body_html = "\n".join(sections)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>NetGuard Audit Report - {target}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 32px; background: #0f172a; color: #e2e8f0; }}
  h1, h2 {{ color: #38bdf8; }}
  .badge {{ display: inline-block; padding: 4px 10px; border-radius: 6px; background: #1e293b; border: 1px solid #38bdf8; }}
  .meta {{ margin: 16px 0; padding: 12px; background: #1e293b; border-radius: 8px; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 12px; background: #1e293b; }}
  th, td {{ padding: 10px 12px; border: 1px solid #334155; text-align: left; font-size: 14px; }}
  th {{ background: #0b1220; color: #93c5fd; }}
</style>
</head>
<body>
  <h1>NetGuard Security Audit Report</h1>
  <p><span class="badge">Target: {target}</span> <span class="badge">Risk: {score}/100 ({grade})</span> <span class="badge">{created_at}</span></p>
  {body_html}
</body>
</html>
"""
