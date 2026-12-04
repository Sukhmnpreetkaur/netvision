"""Tests for Scapy SYN scanner and TCP Connect fallback against localhost."""

import socket
import threading

from netvision.scapy_scanner import run_scapy_syn_scan


def test_scapy_scan_detects_open_and_closed_ports():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(2)
    open_port = srv.getsockname()[1]

    # Reserve an ephemeral closed port
    tmp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tmp.bind(("127.0.0.1", 0))
    closed_port = tmp.getsockname()[1]
    tmp.close()

    stop_flag = threading.Event()

    def accept_loop():
        srv.settimeout(0.2)
        while not stop_flag.is_set():
            try:
                conn, _ = srv.accept()
                conn.close()
            except socket.timeout:
                continue
            except OSError:
                break

    t = threading.Thread(target=accept_loop, daemon=True)
    t.start()

    lines = []
    progress_vals = []
    try:
        summary = run_scapy_syn_scan(
            target="127.0.0.1",
            ports=[open_port, closed_port],
            timeout=0.5,
            allow_fallback=True,
            on_line=lines.append,
            on_progress=progress_vals.append,
        )
        assert len(summary.hosts) == 1
        ports_by_num = {p.port: p for p in summary.hosts[0].ports}
        assert ports_by_num[open_port].state == "open"
        assert ports_by_num[closed_port].state in {"closed", "filtered"}
        assert progress_vals[-1] == 100
        assert any(str(open_port) in ln for ln in lines)
    finally:
        stop_flag.set()
        srv.close()
        t.join(timeout=2)


def test_scapy_scan_cancellation():
    lines = []
    calls = {"count": 0}

    def stop_after_first():
        calls["count"] += 1
        return calls["count"] > 1

    summary = run_scapy_syn_scan(
        target="127.0.0.1",
        ports=[80, 81, 82, 83],
        timeout=0.2,
        allow_fallback=True,
        stop_requested=stop_after_first,
        on_line=lines.append,
    )
    assert len(summary.hosts[0].ports) <= 1
    assert any("Cancelled" in ln for ln in lines)
