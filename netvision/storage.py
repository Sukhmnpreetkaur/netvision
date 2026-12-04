"""SQLite scan history persistence and scan diffing for NetVision."""

from __future__ import annotations

import json
import os
import sqlite3
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

DEFAULT_DB_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "netvision_history.db",
)


@dataclass
class ScanRecord:
    id: int
    timestamp: str
    target: str
    scan_type: str
    command: str
    status: str
    elapsed_seconds: str
    hosts_up: int
    open_ports_count: int
    raw_output: str
    structured_json: str

    def parsed_summary(self) -> Optional[Dict[str, Any]]:
        if not self.structured_json:
            return None
        try:
            return json.loads(self.structured_json)
        except json.JSONDecodeError:
            return None


class ScanHistoryStore:
    """Thread-safe SQLite store for NetVision scan history."""

    def __init__(self, db_path: str = DEFAULT_DB_PATH) -> None:
        self.db_path = db_path
        parent = os.path.dirname(os.path.abspath(db_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    target TEXT NOT NULL,
                    scan_type TEXT NOT NULL,
                    command TEXT NOT NULL,
                    status TEXT NOT NULL,
                    elapsed_seconds TEXT DEFAULT '',
                    hosts_up INTEGER DEFAULT 0,
                    open_ports_count INTEGER DEFAULT 0,
                    raw_output TEXT DEFAULT '',
                    structured_json TEXT DEFAULT ''
                )
                """
            )
            conn.commit()

    def add_scan(
        self,
        timestamp: str,
        target: str,
        scan_type: str,
        command: str,
        status: str,
        elapsed_seconds: str = "",
        hosts_up: int = 0,
        open_ports_count: int = 0,
        raw_output: str = "",
        structured_json: str = "",
    ) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO scans (
                    timestamp, target, scan_type, command, status,
                    elapsed_seconds, hosts_up, open_ports_count,
                    raw_output, structured_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    timestamp,
                    target,
                    scan_type,
                    command,
                    status,
                    elapsed_seconds,
                    hosts_up,
                    open_ports_count,
                    raw_output,
                    structured_json,
                ),
            )
            conn.commit()
            return int(cur.lastrowid)

    def list_scans(self, search: str = "", limit: int = 200) -> List[ScanRecord]:
        with self._connect() as conn:
            if search.strip():
                like = f"%{search.strip()}%"
                rows = conn.execute(
                    """
                    SELECT * FROM scans
                    WHERE target LIKE ? OR scan_type LIKE ? OR command LIKE ?
                    ORDER BY id DESC LIMIT ?
                    """,
                    (like, like, like, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM scans ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [ScanRecord(**dict(r)) for r in rows]

    def get_scan(self, scan_id: int) -> Optional[ScanRecord]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return ScanRecord(**dict(row)) if row else None

    def delete_scan(self, scan_id: int) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
            conn.commit()

    def clear_all(self) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM scans")
            conn.commit()


def _extract_host_ports(summary_dict: Optional[Dict[str, Any]]) -> Dict[str, Dict[str, str]]:
    """Map host_addr -> {'80/tcp': 'open (http)', ...}."""
    mapping: Dict[str, Dict[str, str]] = {}
    if not summary_dict:
        return mapping
    for host in summary_dict.get("hosts", []):
        addr = host.get("address", "unknown")
        ports_map: Dict[str, str] = {}
        for p in host.get("ports", []):
            key = f"{p.get('port')}/{p.get('protocol', 'tcp')}"
            svc = p.get("service", "")
            val = f"{p.get('state', 'unknown')}" + (f" ({svc})" if svc else "")
            ports_map[key] = val
        mapping[addr] = ports_map
    return mapping


def diff_scans(baseline: ScanRecord, current: ScanRecord) -> str:
    """Compare two ScanRecords and return a human-readable diff report."""
    old_map = _extract_host_ports(baseline.parsed_summary())
    new_map = _extract_host_ports(current.parsed_summary())

    lines = [
        f"Scan Diff: #{baseline.id} ({baseline.timestamp} | {baseline.target}) -> "
        f"#{current.id} ({current.timestamp} | {current.target})",
        "=" * 72,
    ]

    if not old_map and not new_map:
        lines.append("No structured port data available in either scan.")
        return "\n".join(lines)

    all_hosts = sorted(set(old_map.keys()) | set(new_map.keys()))
    changes_found = False

    for host in all_hosts:
        old_ports = old_map.get(host, {})
        new_ports = new_map.get(host, {})
        all_ports = sorted(
            set(old_ports.keys()) | set(new_ports.keys()),
            key=lambda k: (int(k.split("/")[0]) if k.split("/")[0].isdigit() else 0, k),
        )

        host_diffs: List[str] = []
        for port_key in all_ports:
            before = old_ports.get(port_key)
            after = new_ports.get(port_key)
            if before is None and after is not None:
                host_diffs.append(f"  + ADDED   {port_key}: {after}")
            elif before is not None and after is None:
                host_diffs.append(f"  - REMOVED {port_key}: was {before}")
            elif before != after:
                host_diffs.append(f"  ~ CHANGED {port_key}: {before} -> {after}")

        if host_diffs:
            changes_found = True
            lines.append(f"\nHost: {host}")
            lines.extend(host_diffs)

    if not changes_found:
        lines.append("\nNo port/state differences detected between these two scans.")
    return "\n".join(lines)
