"""Multi-format scan exporters (TXT, JSON, CSV, HTML) and auto-save helpers."""

from __future__ import annotations

import csv
import html
import io
import json
import os
import re
from datetime import datetime
from typing import Optional

from .nmap_runner import ScanSummary


def sanitize_filename_part(value: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "_", value.strip())
    return cleaned.strip("_") or "target"


def export_txt(raw_output: str, summary: Optional[ScanSummary] = None) -> str:
    if raw_output.strip():
        return raw_output
    if not summary:
        return ""
    lines = [
        f"NetVision Scan Report ({summary.scanner})",
        f"Command: {summary.command}",
        f"Started: {summary.start_time} | Elapsed: {summary.elapsed_seconds}s",
        "-" * 60,
    ]
    for host in summary.hosts:
        lines.append(f"Host: {host.display_name} [{host.status}]")
        if host.os_name:
            lines.append(f"  OS: {host.os_name} ({host.os_accuracy}%)")
        for p in host.ports:
            lines.append(
                f"  {p.port}/{p.protocol}\t{p.state}\t{p.service}\t{p.version_banner}\t[{p.risk}]"
            )
    return "\n".join(lines)


def export_json(summary: Optional[ScanSummary], raw_output: str = "", target: str = "") -> str:
    payload = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "target": target,
        "summary": summary.to_dict() if summary else None,
        "raw_output": raw_output,
    }
    return json.dumps(payload, indent=2)


def export_csv(summary: Optional[ScanSummary]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "Host",
            "Hostnames",
            "Host Status",
            "OS",
            "Port",
            "Protocol",
            "State",
            "Reason",
            "Service",
            "Version",
            "Risk",
            "Scripts",
        ]
    )
    if summary:
        for host in summary.hosts:
            hostnames_str = ";".join(host.hostnames)
            if not host.ports:
                writer.writerow(
                    [
                        host.address,
                        hostnames_str,
                        host.status,
                        host.os_name,
                        "",
                        "",
                        "",
                        "",
                        "",
                        "",
                        "",
                        "",
                    ]
                )
            else:
                for p in host.ports:
                    scripts_str = " | ".join(f"{s.id}: {s.output}" for s in p.scripts)
                    writer.writerow(
                        [
                            host.address,
                            hostnames_str,
                            host.status,
                            host.os_name,
                            p.port,
                            p.protocol,
                            p.state,
                            p.reason,
                            p.service,
                            p.version_banner,
                            p.risk,
                            scripts_str,
                        ]
                    )
    return buf.getvalue()


def export_html(
    summary: Optional[ScanSummary],
    raw_output: str = "",
    target: str = "",
    scan_type: str = "",
) -> str:
    """Generate a self-contained styled HTML report."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    open_ports = 0
    high_risk = 0
    hosts_up = summary.hosts_up if summary else 0

    rows_html = []
    if summary:
        for host in summary.hosts:
            for p in host.ports:
                if p.state == "open":
                    open_ports += 1
                if p.risk == "HIGH":
                    high_risk += 1
                badge_cls = {
                    "HIGH": "badge-high",
                    "MEDIUM": "badge-med",
                    "LOW": "badge-low",
                }.get(p.risk, "badge-info")
                scripts_html = "<br>".join(
                    f"<b>{html.escape(s.id)}</b>: <code>{html.escape(s.output)}</code>"
                    for s in p.scripts
                )
                rows_html.append(
                    f"<tr>"
                    f"<td>{html.escape(host.display_name)}</td>"
                    f"<td>{p.port}/{html.escape(p.protocol)}</td>"
                    f"<td><span class='state-{html.escape(p.state)}'>{html.escape(p.state)}</span></td>"
                    f"<td>{html.escape(p.service)}</td>"
                    f"<td>{html.escape(p.version_banner)}</td>"
                    f"<td><span class='badge {badge_cls}'>{html.escape(p.risk)}</span></td>"
                    f"<td>{scripts_html}</td>"
                    f"</tr>"
                )

    table_body = "\n".join(rows_html) if rows_html else (
        "<tr><td colspan='7' style='text-align:center;color:#94a3b8;'>No port rows recorded.</td></tr>"
    )
    cmd_escaped = html.escape(summary.command if summary else "")
    raw_escaped = html.escape(raw_output)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>NetVision Scan Report - {html.escape(target)}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 28px; }}
  .container {{ max-width: 1180px; margin: 0 auto; }}
  h1 {{ color: #22d3ee; margin-bottom: 4px; }}
  .meta {{ color: #94a3b8; font-size: 13px; margin-bottom: 20px; }}
  .cards {{ display: flex; gap: 14px; flex-wrap: wrap; margin-bottom: 22px; }}
  .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 14px 18px; min-width: 160px; }}
  .card .label {{ font-size: 12px; color: #94a3b8; text-transform: uppercase; }}
  .card .val {{ font-size: 24px; font-weight: 700; color: #f8fafc; margin-top: 4px; }}
  table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 10px; overflow: hidden; margin-bottom: 24px; }}
  th, td {{ padding: 10px 12px; border-bottom: 1px solid #334155; text-align: left; font-size: 13px; vertical-align: top; }}
  th {{ background: #0b1220; color: #38bdf8; font-weight: 600; }}
  .badge {{ padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }}
  .badge-high {{ background: #7f1d1d; color: #fecaca; }}
  .badge-med {{ background: #78350f; color: #fde68a; }}
  .badge-low {{ background: #064e3b; color: #a7f3d0; }}
  .badge-info {{ background: #334155; color: #cbd5e1; }}
  .state-open {{ color: #4ade80; font-weight: 700; }}
  .state-closed {{ color: #f87171; }}
  .state-filtered {{ color: #fbbf24; }}
  pre {{ background: #020617; border: 1px solid #334155; border-radius: 8px; padding: 14px; overflow-x: auto; font-size: 12px; color: #a7f3d0; }}
</style>
</head>
<body>
<div class="container">
  <h1>NetVision Security Scan Report</h1>
  <div class="meta">Target: <b>{html.escape(target)}</b> | Scan Type: <b>{html.escape(scan_type)}</b> | Generated: {now}</div>
  <div class="meta">Command: <code>{cmd_escaped}</code></div>
  <div class="cards">
    <div class="card"><div class="label">Hosts Up</div><div class="val">{hosts_up}</div></div>
    <div class="card"><div class="label">Open Ports</div><div class="val">{open_ports}</div></div>
    <div class="card"><div class="label">High Risk Ports</div><div class="val">{high_risk}</div></div>
    <div class="card"><div class="label">Elapsed</div><div class="val">{html.escape(summary.elapsed_seconds if summary and summary.elapsed_seconds else "—")}s</div></div>
  </div>
  <table>
    <thead>
      <tr><th>Host</th><th>Port</th><th>State</th><th>Service</th><th>Version</th><th>Risk</th><th>NSE Scripts</th></tr>
    </thead>
    <tbody>
      {table_body}
    </tbody>
  </table>
  <h2>Raw Output</h2>
  <pre>{raw_escaped}</pre>
</div>
</body>
</html>
"""


def save_report_to_file(
    file_path: str,
    raw_output: str,
    summary: Optional[ScanSummary] = None,
    target: str = "",
    scan_type: str = "",
) -> None:
    ext = os.path.splitext(file_path)[1].lower()
    if ext == ".json":
        content = export_json(summary, raw_output=raw_output, target=target)
    elif ext == ".csv":
        content = export_csv(summary)
    elif ext in {".html", ".htm"}:
        content = export_html(summary, raw_output=raw_output, target=target, scan_type=scan_type)
    else:
        content = export_txt(raw_output, summary=summary)

    parent = os.path.dirname(os.path.abspath(file_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(file_path, "w", encoding="utf-8") as fh:
        fh.write(content)


def auto_save_scan(
    scans_dir: str,
    target: str,
    scan_type: str,
    raw_output: str,
    summary: Optional[ScanSummary] = None,
) -> str:
    """Save TXT + HTML reports into scans_dir and return the TXT path."""
    os.makedirs(scans_dir, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_target = sanitize_filename_part(target)
    safe_type = sanitize_filename_part(scan_type)
    base = os.path.join(scans_dir, f"{stamp}_{safe_target}_{safe_type}")

    txt_path = f"{base}.txt"
    html_path = f"{base}.html"
    save_report_to_file(txt_path, raw_output, summary=summary, target=target, scan_type=scan_type)
    save_report_to_file(html_path, raw_output, summary=summary, target=target, scan_type=scan_type)
    return txt_path
