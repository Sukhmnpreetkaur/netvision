"""Headless PySide6 GUI integration tests for EnhancedNmapScanner."""

import os
import socket
import threading

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QEventLoop, QTimer
from PySide6.QtWidgets import QApplication

from netvision.main_window import EnhancedNmapScanner


def _get_app():
    return QApplication.instance() or QApplication([])


def test_gui_controls_preview_and_theme(tmp_path):
    _get_app()
    win = EnhancedNmapScanner(
        db_path=str(tmp_path / "gui_test.db"),
        scans_dir=str(tmp_path / "scans"),
    )
    try:
        win.target_input.setText("192.168.1.0/24")
        win.scan_type.setCurrentText("Subnet Scan")
        win.nse_input.setText("http-title,ssl-cert")
        win.timing_combo.setCurrentText("T4 (Aggressive)")
        preview = win.command_preview.text()
        assert "192.168.1.0/24" in preview
        assert "--script http-title,ssl-cert" in preview
        assert "-T4" in preview

        # Port input visibility toggles properly
        win.scan_type.setCurrentText("Specific Ports Scan")
        assert not win.port_input.isHidden()
        win.scan_type.setCurrentText("Ping Scan (Live Hosts)")
        assert win.port_input.isHidden()

        # Theme toggle
        win.apply_theme("light")
        assert win.current_theme == "light"
        win.apply_theme("dark")
        assert win.current_theme == "dark"
    finally:
        win.close()


def test_gui_live_scan_and_autosave(tmp_path):
    app = _get_app()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(2)
    open_port = srv.getsockname()[1]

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

    win = EnhancedNmapScanner(
        db_path=str(tmp_path / "gui_live.db"),
        scans_dir=str(tmp_path / "scans"),
    )
    try:
        win.auto_save_checkbox.setChecked(True)
        win.detailed_log_checkbox.setChecked(True)
        win.target_input.setText("127.0.0.1")
        win.scan_type.setCurrentText("Specific Ports Scan")
        win.port_input.setText(str(open_port))
        win.extra_flags_input.setText("-sT -Pn")

        loop = QEventLoop()
        win.start_scan()
        assert win.active_worker is not None
        win.active_worker.completed_signal.connect(lambda *_: loop.quit())
        QTimer.singleShot(25000, loop.quit)
        loop.exec()
        app.processEvents()

        assert win.results_table.rowCount() >= 1
        assert win.results_table.item(0, 1).text() == str(open_port)
        assert win.results_table.item(0, 3).text() == "open"
        assert win.history_table.rowCount() == 1
        scans_files = list((tmp_path / "scans").glob("*"))
        assert any(p.suffix == ".html" for p in scans_files)
        assert any(p.suffix == ".txt" for p in scans_files)
    finally:
        stop_flag.set()
        srv.close()
        t.join(timeout=2)
        win.close()


def test_gui_scapy_scan_history_load_and_recon(tmp_path):
    app = _get_app()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(2)
    open_port = srv.getsockname()[1]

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

    win = EnhancedNmapScanner(
        db_path=str(tmp_path / "gui_scapy.db"),
        scans_dir=str(tmp_path / "scans"),
    )
    try:
        win.target_input.setText("127.0.0.1")
        win.scan_type.setCurrentText("Scapy TCP SYN Scan")
        win.port_input.setText(str(open_port))

        loop = QEventLoop()
        win.start_scan()
        assert win.active_worker is not None
        win.active_worker.completed_signal.connect(lambda *_: loop.quit())
        QTimer.singleShot(15000, loop.quit)
        loop.exec()
        app.processEvents()

        assert win.results_table.rowCount() == 1
        assert win.results_table.item(0, 3).text() == "open"
        assert win.history_table.rowCount() == 1

        # Test loading from history
        win.clear_results()
        assert win.results_table.rowCount() == 0
        win.history_table.selectRow(0)
        win.load_selected_history()
        assert win.results_table.rowCount() == 1

        # Test DNS Recon task inside GUI
        recon_loop = QEventLoop()
        win.recon_target.setText("localhost")
        win.run_recon_task("dns")
        assert win.recon_worker is not None
        win.recon_worker.completed_signal.connect(lambda *_: recon_loop.quit())
        QTimer.singleShot(10000, recon_loop.quit)
        recon_loop.exec()
        app.processEvents()
        assert "127.0.0.1" in win.recon_output.toPlainText() or "::1" in win.recon_output.toPlainText()
    finally:
        stop_flag.set()
        srv.close()
        t.join(timeout=2)
        win.close()
