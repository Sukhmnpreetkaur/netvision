"""Tests for SQLite history persistence, scan diffing, and multi-format export."""

import csv
import io
import json

from netvision.nmap_runner import HostResult, PortResult, ScanSummary, ScriptResult
from netvision.exporters import auto_save_scan, export_csv, export_html, export_json, save_report_to_file
from netvision.storage import ScanHistoryStore, diff_scans


def _make_summary(ports_spec):
    ports = [
        PortResult(port=p, protocol="tcp", state=st, service=svc, risk="MEDIUM")
        for p, st, svc in ports_spec
    ]
    if ports:
        ports[0].scripts.append(ScriptResult("banner", "SSH-2.0-OpenSSH"))
    return ScanSummary(
        scanner="nmap",
        command="nmap -sV 127.0.0.1",
        elapsed_seconds="0.85",
        hosts_up=1,
        hosts_total=1,
        hosts=[HostResult(address="127.0.0.1", status="up", ports=ports)],
    )


def test_storage_crud_and_diff(tmp_path):
    db_file = str(tmp_path / "hist.db")
    store = ScanHistoryStore(db_file)

    s1 = _make_summary([(22, "open", "ssh"), (80, "closed", "http")])
    s2 = _make_summary([(22, "open", "ssh"), (80, "open", "http"), (443, "open", "https")])

    id1 = store.add_scan(
        timestamp="2026-12-04 12:00:00",
        target="127.0.0.1",
        scan_type="Service and Version Detection",
        command="nmap -sV 127.0.0.1",
        status="Completed",
        hosts_up=1,
        open_ports_count=1,
        raw_output="raw1",
        structured_json=json.dumps(s1.to_dict()),
    )
    id2 = store.add_scan(
        timestamp="2026-12-04 12:05:00",
        target="127.0.0.1",
        scan_type="Service and Version Detection",
        command="nmap -sV 127.0.0.1",
        status="Completed",
        hosts_up=1,
        open_ports_count=3,
        raw_output="raw2",
        structured_json=json.dumps(s2.to_dict()),
    )

    listed = store.list_scans(search="127.0.0.1")
    assert len(listed) == 2
    assert listed[0].id == id2

    diff_text = diff_scans(store.get_scan(id1), store.get_scan(id2))
    assert "CHANGED 80/tcp" in diff_text
    assert "ADDED   443/tcp" in diff_text

    store.delete_scan(id1)
    assert len(store.list_scans()) == 1


def test_exporters_all_formats(tmp_path):
    summary = _make_summary([(22, "open", "ssh"), (3389, "open", "ms-wbt-server")])
    raw = "22/tcp open ssh\n3389/tcp open ms-wbt-server"

    j = json.loads(export_json(summary, raw_output=raw, target="127.0.0.1"))
    assert j["target"] == "127.0.0.1"
    assert len(j["summary"]["hosts"][0]["ports"]) == 2

    rows = list(csv.reader(io.StringIO(export_csv(summary))))
    assert rows[0][0] == "Host"
    assert len(rows) == 3

    html_doc = export_html(summary, raw_output=raw, target="127.0.0.1", scan_type="TCP Connect Scan")
    assert "NetVision Security Scan Report" in html_doc
    assert "3389/tcp" in html_doc

    out_html = tmp_path / "report.html"
    save_report_to_file(str(out_html), raw, summary=summary, target="127.0.0.1", scan_type="Test")
    assert out_html.is_file()

    auto_txt = auto_save_scan(str(tmp_path / "scans"), "127.0.0.1", "Test Scan", raw, summary=summary)
    assert auto_txt.endswith(".txt")
