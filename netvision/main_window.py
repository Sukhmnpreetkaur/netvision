"""Main PySide6 GUI window for NetVision - Ultimate Nmap & Scapy Scanner."""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime
from typing import List, Optional

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QAction, QColor, QDesktopServices, QFont
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QDockWidget,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMenu,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSplitter,
    QStatusBar,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from .exporters import auto_save_scan, save_report_to_file
from .nmap_runner import (
    PORTS_OPTIONAL_OR_REQUIRED_SCAN_TYPES,
    PORTS_REQUIRED_SCAN_TYPES,
    PRESET_NSE_SCRIPTS,
    SCAN_TYPE_OPTIONS,
    TIMING_TEMPLATES,
    ScanSummary,
    build_nmap_command,
    find_nmap_executable,
    get_nmap_version,
)
from .scapy_scanner import DEFAULT_SCAPY_PORTS, check_raw_socket_capability
from .storage import ScanHistoryStore, ScanRecord, diff_scans
from .themes import CLEAN_LIGHT_QSS, CYBER_DARK_QSS
from .validation import parse_extra_flags, parse_ports, parse_targets
from .workers import NmapScanWorker, ReconWorker, ScapyScanWorker


class NseSelectorDialog(QDialog):
    """Multi-select dialog for choosing one or more NSE scripts."""

    def __init__(self, current_scripts: List[str], parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Select NSE Scripts")
        self.resize(380, 420)
        layout = QVBoxLayout(self)

        layout.addWidget(QLabel("Select one or more Nmap Scripting Engine (NSE) scripts:"))

        self.list_widget = QListWidget(self)
        selected_set = {s.strip() for s in current_scripts if s.strip()}
        all_scripts = list(dict.fromkeys(PRESET_NSE_SCRIPTS + sorted(selected_set)))
        for script_name in all_scripts:
            item = QListWidgetItem(script_name)
            item.setFlags(item.flags() | Qt.ItemIsUserCheckable)
            item.setCheckState(Qt.Checked if script_name in selected_set else Qt.Unchecked)
            self.list_widget.addItem(item)
        layout.addWidget(self.list_widget)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel, self)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def selected_scripts(self) -> List[str]:
        chosen: List[str] = []
        for i in range(self.list_widget.count()):
            item = self.list_widget.item(i)
            if item.checkState() == Qt.Checked:
                chosen.append(item.text())
        return chosen


class EnhancedNmapScanner(QMainWindow):
    """Upgraded NetVision main window combining Nmap, Scapy, Recon, History, and Reporting."""

    def __init__(self, db_path: Optional[str] = None, scans_dir: Optional[str] = None) -> None:
        super().__init__()
        self.setWindowTitle("NetVision - Ultimate Network Scanner v2.0")
        self.resize(1360, 920)

        project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.scans_dir = scans_dir or os.path.join(project_root, "scans")
        self.history_store = ScanHistoryStore(db_path) if db_path else ScanHistoryStore()

        self.current_theme = "dark"
        self.nmap_bin = find_nmap_executable()
        self.nmap_version = get_nmap_version(self.nmap_bin)
        self.active_worker: Optional[NmapScanWorker | ScapyScanWorker] = None
        self.recon_worker: Optional[ReconWorker] = None
        self.current_summary: Optional[ScanSummary] = None
        self.current_raw_lines: List[str] = []
        self.current_target: str = ""
        self.current_scan_type: str = ""
        self.current_command_str: str = ""

        self.init_ui()
        self.create_menu()
        self.create_advanced_dock()
        self.apply_theme("dark")
        self.update_command_preview()
        self.refresh_history_table()

    # ------------------------------------------------------------------
    # UI Construction
    # ------------------------------------------------------------------
    def init_ui(self) -> None:
        container = QWidget(self)
        main_layout = QVBoxLayout(container)
        main_layout.setContentsMargins(14, 10, 14, 10)
        main_layout.setSpacing(10)

        # Header Row
        header_layout = QHBoxLayout()
        title_label = QLabel("NetVision - Ultimate Nmap & Scapy Scanner", self)
        title_label.setStyleSheet("font-size: 22px; font-weight: bold; color: #38bdf8;")
        header_layout.addWidget(title_label)
        header_layout.addStretch()

        nmap_badge = self.nmap_version if self.nmap_version else "Nmap: Not Found"
        cap_ok, _ = check_raw_socket_capability()
        scapy_badge = "Scapy Raw SYN: Ready" if cap_ok else "Scapy: TCP Connect Fallback Ready"
        self.env_label = QLabel(f"{nmap_badge}  |  {scapy_badge}", self)
        self.env_label.setStyleSheet("color: #94a3b8; font-size: 12px;")
        header_layout.addWidget(self.env_label)
        main_layout.addLayout(header_layout)

        # Scan Configuration
        options_group = QGroupBox("Scan Configuration", self)
        form_layout = QFormLayout()
        form_layout.setSpacing(8)

        # Target row with quick-fill buttons
        target_row = QHBoxLayout()
        self.target_input = QLineEdit(self)
        self.target_input.setPlaceholderText(
            "IP, hostname, CIDR (192.168.1.0/24), range (192.168.1.1-50), or multiple targets"
        )
        self.target_input.setToolTip(
            "Supports IPv4/IPv6, hostnames/localhost, CIDR subnets, IP ranges, or comma/space-separated targets."
        )
        self.target_input.textChanged.connect(self.update_command_preview)
        target_row.addWidget(self.target_input, stretch=1)

        btn_local = QPushButton("localhost", self)
        btn_local.setToolTip("Fill target with 127.0.0.1")
        btn_local.clicked.connect(lambda: self.target_input.setText("127.0.0.1"))
        target_row.addWidget(btn_local)
        form_layout.addRow("Target:", target_row)

        # Scan Type + Timing on same row
        type_row = QHBoxLayout()
        self.scan_type = QComboBox(self)
        self.scan_type.addItems(SCAN_TYPE_OPTIONS)
        self.scan_type.currentIndexChanged.connect(self.on_scan_type_changed)
        type_row.addWidget(self.scan_type, stretch=2)

        type_row.addWidget(QLabel("Timing:"))
        self.timing_combo = QComboBox(self)
        self.timing_combo.addItems(list(TIMING_TEMPLATES.keys()))
        self.timing_combo.currentIndexChanged.connect(self.update_command_preview)
        type_row.addWidget(self.timing_combo, stretch=1)
        form_layout.addRow("Scan Type:", type_row)

        # Ports input row
        self.port_label = QLabel("Ports:")
        self.port_input = QLineEdit(self)
        self.port_input.setPlaceholderText("e.g., 22,80,443,8000-8080 (blank = default)")
        self.port_input.textChanged.connect(self.update_command_preview)
        form_layout.addRow(self.port_label, self.port_input)

        # Multi-NSE Script row
        nse_row = QHBoxLayout()
        self.nse_input = QLineEdit(self)
        self.nse_input.setPlaceholderText("Optional comma-separated NSE scripts (e.g., http-title,ssl-cert)")
        self.nse_input.textChanged.connect(self.update_command_preview)
        nse_row.addWidget(self.nse_input, stretch=1)

        self.nse_pick_btn = QPushButton("Select NSE Scripts...", self)
        self.nse_pick_btn.clicked.connect(self.open_nse_dialog)
        nse_row.addWidget(self.nse_pick_btn)
        form_layout.addRow("NSE Scripts:", nse_row)

        # Extra Flags + Command Preview
        self.extra_flags_input = QLineEdit(self)
        self.extra_flags_input.setPlaceholderText("Optional extra Nmap flags (e.g., -Pn --top-ports 100)")
        self.extra_flags_input.textChanged.connect(self.update_command_preview)
        form_layout.addRow("Extra Flags:", self.extra_flags_input)

        self.command_preview = QLineEdit(self)
        self.command_preview.setReadOnly(True)
        self.command_preview.setFont(QFont("Consolas", 10))
        form_layout.addRow("Command Preview:", self.command_preview)

        options_group.setLayout(form_layout)
        main_layout.addWidget(options_group)

        # Action Buttons
        button_layout = QHBoxLayout()
        self.scan_button = QPushButton("Start Scan", self)
        self.scan_button.setObjectName("primaryBtn")
        self.scan_button.clicked.connect(self.start_scan)
        button_layout.addWidget(self.scan_button)

        self.stop_button = QPushButton("Stop Scan", self)
        self.stop_button.setObjectName("dangerBtn")
        self.stop_button.setEnabled(False)
        self.stop_button.clicked.connect(self.stop_scan)
        button_layout.addWidget(self.stop_button)

        self.export_button = QPushButton("Save Report (TXT/HTML/JSON/CSV)", self)
        self.export_button.setObjectName("successBtn")
        self.export_button.clicked.connect(self.save_results)
        button_layout.addWidget(self.export_button)

        self.clear_button = QPushButton("Clear", self)
        self.clear_button.clicked.connect(self.clear_results)
        button_layout.addWidget(self.clear_button)
        main_layout.addLayout(button_layout)

        # Progress Bar
        self.progress_bar = QProgressBar(self)
        self.progress_bar.setValue(0)
        main_layout.addWidget(self.progress_bar)

        # Tabs
        self.tab_widget = QTabWidget(self)
        self.tab_widget.addTab(self._build_structured_tab(), "Structured Results")
        self.tab_widget.addTab(self._build_console_tab(), "Console Output")
        self.tab_widget.addTab(self._build_history_tab(), "Scan History && Diff")
        self.tab_widget.addTab(self._build_recon_tab(), "Network Recon Toolkit")
        main_layout.addWidget(self.tab_widget, stretch=1)

        self.setCentralWidget(container)

        self.status_bar = QStatusBar(self)
        self.setStatusBar(self.status_bar)
        self.status_bar.showMessage("Ready")
        self.on_scan_type_changed()

    def _build_structured_tab(self) -> QWidget:
        tab = QWidget(self)
        layout = QVBoxLayout(tab)

        # KPI Cards
        kpi_row = QHBoxLayout()
        self.kpi_hosts = QLabel("Hosts Up: 0", self)
        self.kpi_open = QLabel("Open Ports: 0", self)
        self.kpi_high = QLabel("High Risk: 0", self)
        self.kpi_elapsed = QLabel("Elapsed: —", self)
        for lbl in (self.kpi_hosts, self.kpi_open, self.kpi_high, self.kpi_elapsed):
            lbl.setObjectName("kpiCard")
            lbl.setStyleSheet("font-size: 13px; font-weight: 600;")
            kpi_row.addWidget(lbl)
        kpi_row.addStretch()

        self.show_closed_cb = QCheckBox("Show closed/filtered", self)
        self.show_closed_cb.setChecked(True)
        self.show_closed_cb.stateChanged.connect(self.refresh_structured_table)
        kpi_row.addWidget(self.show_closed_cb)

        self.results_filter = QLineEdit(self)
        self.results_filter.setPlaceholderText("Filter port, service, host...")
        self.results_filter.setMaximumWidth(220)
        self.results_filter.textChanged.connect(self.refresh_structured_table)
        kpi_row.addWidget(self.results_filter)
        layout.addLayout(kpi_row)

        splitter = QSplitter(Qt.Vertical, self)

        self.results_table = QTableWidget(0, 8, self)
        self.results_table.setHorizontalHeaderLabels(
            ["Host", "Port", "Proto", "State", "Service", "Version", "Risk", "OS / Scripts"]
        )
        self.results_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.results_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.results_table.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive)
        self.results_table.horizontalHeader().setStretchLastSection(True)
        self.results_table.itemSelectionChanged.connect(self.on_result_row_selected)
        splitter.addWidget(self.results_table)

        self.port_details_box = QTextEdit(self)
        self.port_details_box.setReadOnly(True)
        self.port_details_box.setPlaceholderText(
            "Select any row above to inspect host OS, MAC/vendor, and NSE script output."
        )
        self.port_details_box.setMaximumHeight(160)
        splitter.addWidget(self.port_details_box)

        layout.addWidget(splitter)
        return tab

    def _build_console_tab(self) -> QWidget:
        tab = QWidget(self)
        layout = QVBoxLayout(tab)
        self.result_display = QTextEdit(self)
        self.result_display.setReadOnly(True)
        self.result_display.setFont(QFont("Consolas", 10))
        self.result_display.setPlaceholderText("Live Nmap / Scapy output will appear here...")
        layout.addWidget(self.result_display)
        return tab

    def _build_history_tab(self) -> QWidget:
        tab = QWidget(self)
        layout = QVBoxLayout(tab)

        controls = QHBoxLayout()
        self.history_search = QLineEdit(self)
        self.history_search.setPlaceholderText("Search history by target, scan type, or command...")
        self.history_search.textChanged.connect(self.refresh_history_table)
        controls.addWidget(self.history_search, stretch=1)

        btn_load = QPushButton("Load Scan", self)
        btn_load.clicked.connect(self.load_selected_history)
        controls.addWidget(btn_load)

        btn_rerun = QPushButton("Re-run Target", self)
        btn_rerun.clicked.connect(self.rerun_selected_history)
        controls.addWidget(btn_rerun)

        btn_diff = QPushButton("Compare Selected (2)", self)
        btn_diff.clicked.connect(self.compare_selected_history)
        controls.addWidget(btn_diff)

        btn_del = QPushButton("Delete", self)
        btn_del.clicked.connect(self.delete_selected_history)
        controls.addWidget(btn_del)
        layout.addLayout(controls)

        self.history_table = QTableWidget(0, 7, self)
        self.history_table.setHorizontalHeaderLabels(
            ["ID", "Timestamp", "Target", "Scan Type", "Status", "Hosts Up", "Open Ports"]
        )
        self.history_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.history_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.history_table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.history_table.horizontalHeader().setStretchLastSection(True)
        self.history_table.cellDoubleClicked.connect(lambda _r, _c: self.load_selected_history())
        layout.addWidget(self.history_table)
        return tab

    def _build_recon_tab(self) -> QWidget:
        tab = QWidget(self)
        layout = QVBoxLayout(tab)

        top = QHBoxLayout()
        self.recon_target = QLineEdit(self)
        self.recon_target.setPlaceholderText("Enter domain or IP for DNS / Traceroute / WHOIS / Geo-IP...")
        top.addWidget(self.recon_target, stretch=1)

        for label, task in (
            ("DNS / Reverse DNS", "dns"),
            ("Traceroute", "traceroute"),
            ("WHOIS / RDAP", "whois"),
            ("Geo-IP && ASN", "geoip"),
        ):
            btn = QPushButton(label, self)
            btn.clicked.connect(lambda _checked=False, t=task: self.run_recon_task(t))
            top.addWidget(btn)

        self.recon_stop_btn = QPushButton("Stop", self)
        self.recon_stop_btn.setEnabled(False)
        self.recon_stop_btn.clicked.connect(self.stop_recon_task)
        top.addWidget(self.recon_stop_btn)
        layout.addLayout(top)

        self.recon_output = QTextEdit(self)
        self.recon_output.setReadOnly(True)
        self.recon_output.setFont(QFont("Consolas", 10))
        self.recon_output.setPlaceholderText("Reconnaissance output will appear here...")
        layout.addWidget(self.recon_output)
        return tab

    def create_menu(self) -> None:
        menu_bar = self.menuBar()

        file_menu = QMenu("File", self)
        menu_bar.addMenu(file_menu)

        save_action = QAction("Save Report...", self)
        save_action.triggered.connect(self.save_results)
        file_menu.addAction(save_action)

        open_scans_action = QAction("Open Auto-Saved Scans Folder", self)
        open_scans_action.triggered.connect(self.open_scans_folder)
        file_menu.addAction(open_scans_action)

        file_menu.addSeparator()
        exit_action = QAction("Exit", self)
        exit_action.triggered.connect(self.close)
        file_menu.addAction(exit_action)

        view_menu = QMenu("View", self)
        menu_bar.addMenu(view_menu)

        dark_action = QAction("Cyber Dark Theme", self)
        dark_action.triggered.connect(lambda: self.apply_theme("dark"))
        view_menu.addAction(dark_action)

        light_action = QAction("Clean Light Theme", self)
        light_action.triggered.connect(lambda: self.apply_theme("light"))
        view_menu.addAction(light_action)

        help_menu = QMenu("Help", self)
        menu_bar.addMenu(help_menu)

        env_action = QAction("Environment Diagnostics", self)
        env_action.triggered.connect(self.show_diagnostics)
        help_menu.addAction(env_action)

        about_action = QAction("About NetVision", self)
        about_action.triggered.connect(self.show_about)
        help_menu.addAction(about_action)

    def create_advanced_dock(self) -> None:
        self.advanced_dock = QDockWidget("Advanced Options / Live Log", self)
        self.advanced_dock.setAllowedAreas(Qt.LeftDockWidgetArea | Qt.RightDockWidgetArea)
        dock_container = QWidget(self)
        dock_layout = QVBoxLayout(dock_container)

        adv_group = QGroupBox("Preferences", dock_container)
        adv_layout = QFormLayout()

        self.auto_save_checkbox = QCheckBox("Auto-save TXT + HTML", dock_container)
        self.auto_save_checkbox.setToolTip("Automatically save TXT and HTML reports into ./scans/ when a scan finishes.")
        adv_layout.addRow(self.auto_save_checkbox)

        self.detailed_log_checkbox = QCheckBox("Verbose Nmap (-v) && debug log", dock_container)
        self.detailed_log_checkbox.stateChanged.connect(self.update_command_preview)
        adv_layout.addRow(self.detailed_log_checkbox)

        self.theme_combo = QComboBox(dock_container)
        self.theme_combo.addItems(["Cyber Dark", "Clean Light"])
        self.theme_combo.currentIndexChanged.connect(
            lambda idx: self.apply_theme("dark" if idx == 0 else "light")
        )
        adv_layout.addRow("Theme:", self.theme_combo)

        adv_group.setLayout(adv_layout)
        dock_layout.addWidget(adv_group)

        log_header = QHBoxLayout()
        log_header.addWidget(QLabel("Live Execution Log:"))
        clear_log_btn = QPushButton("Clear Log", dock_container)
        clear_log_btn.clicked.connect(lambda: self.advanced_log.clear())
        log_header.addWidget(clear_log_btn)
        dock_layout.addLayout(log_header)

        self.advanced_log = QTextEdit(dock_container)
        self.advanced_log.setReadOnly(True)
        self.advanced_log.setFont(QFont("Consolas", 9))
        dock_layout.addWidget(self.advanced_log, stretch=1)

        self.advanced_dock.setWidget(dock_container)
        self.addDockWidget(Qt.RightDockWidgetArea, self.advanced_dock)

    # ------------------------------------------------------------------
    # Theme & UI State Helpers
    # ------------------------------------------------------------------
    def apply_theme(self, theme_name: str) -> None:
        self.current_theme = theme_name
        app = QApplication.instance()
        qss = CYBER_DARK_QSS if theme_name == "dark" else CLEAN_LIGHT_QSS
        if app is not None:
            app.setStyleSheet(qss)
        else:
            self.setStyleSheet(qss)
        if hasattr(self, "theme_combo"):
            self.theme_combo.blockSignals(True)
            self.theme_combo.setCurrentIndex(0 if theme_name == "dark" else 1)
            self.theme_combo.blockSignals(False)

    def on_scan_type_changed(self) -> None:
        option = self.scan_type.currentText()
        show_ports = option in PORTS_OPTIONAL_OR_REQUIRED_SCAN_TYPES
        self.port_input.setVisible(show_ports)
        self.port_label.setVisible(show_ports)

        is_scapy = option == "Scapy TCP SYN Scan"
        self.nse_input.setEnabled(not is_scapy)
        self.nse_pick_btn.setEnabled(not is_scapy)
        self.timing_combo.setEnabled(not is_scapy)
        self.extra_flags_input.setEnabled(not is_scapy)
        self.update_command_preview()

    def open_nse_dialog(self) -> None:
        current = [s.strip() for s in self.nse_input.text().split(",") if s.strip()]
        dlg = NseSelectorDialog(current, self)
        if dlg.exec() == QDialog.Accepted:
            self.nse_input.setText(",".join(dlg.selected_scripts()))

    def update_command_preview(self) -> None:
        option = self.scan_type.currentText()
        raw_target = self.target_input.text().strip() or "<target>"
        if option == "Scapy TCP SYN Scan":
            ports_txt = self.port_input.text().strip() or ",".join(map(str, DEFAULT_SCAPY_PORTS))
            self.command_preview.setText(f"scapy-syn --target {raw_target} --ports {ports_txt}")
            return

        target_res = parse_targets(raw_target, option) if raw_target != "<target>" else None
        targets = target_res.targets if (target_res and target_res.valid) else [raw_target]

        ports_spec = ""
        if not self.port_input.isHidden() and self.port_input.text().strip():
            ok, _, norm, _ = parse_ports(self.port_input.text())
            ports_spec = norm if ok else self.port_input.text().strip()

        nse_list = [s.strip() for s in self.nse_input.text().split(",") if s.strip()]
        ok_flags, extra, _ = parse_extra_flags(self.extra_flags_input.text())
        cmd = build_nmap_command(
            targets=targets,
            scan_option=option,
            ports_spec=ports_spec,
            nse_scripts=nse_list,
            timing_label=self.timing_combo.currentText(),
            extra_flags=extra if ok_flags else [],
            verbose=hasattr(self, "detailed_log_checkbox") and self.detailed_log_checkbox.isChecked(),
            nmap_bin="nmap",
            include_stats=False,
        )
        self.command_preview.setText(" ".join(cmd))

    def _set_scanning_state(self, running: bool) -> None:
        self.scan_button.setEnabled(not running)
        self.stop_button.setEnabled(running)

    # ------------------------------------------------------------------
    # Scan Execution
    # ------------------------------------------------------------------
    def start_scan(self) -> None:
        if self.active_worker is not None and self.active_worker.isRunning():
            self.show_message("A scan is already in progress. Stop it before starting a new one.")
            return

        raw_target = self.target_input.text().strip()
        scan_option = self.scan_type.currentText()
        target_res = parse_targets(raw_target, scan_option)
        if not target_res.valid:
            self.show_message(target_res.error)
            return

        ports_txt = self.port_input.text().strip()
        ports_list: List[int] = []
        ports_spec = ""

        if scan_option in PORTS_REQUIRED_SCAN_TYPES:
            ok, ports_list, ports_spec, err = parse_ports(ports_txt)
            if not ok:
                self.show_message(err)
                return
        elif not self.port_input.isHidden() and ports_txt:
            ok, ports_list, ports_spec, err = parse_ports(ports_txt)
            if not ok:
                self.show_message(err)
                return

        self.current_raw_lines = []
        self.current_summary = None
        self.current_target = raw_target
        self.current_scan_type = scan_option
        self.result_display.clear()
        self.results_table.setRowCount(0)
        self.port_details_box.clear()
        self.progress_bar.setValue(0)

        if scan_option == "Scapy TCP SYN Scan":
            if len(target_res.targets) > 1 or "/" in target_res.targets[0] or "-" in target_res.targets[0]:
                self.show_message("Scapy TCP SYN Scan expects a single IP or hostname target.")
                return
            scapy_ports = ports_list if ports_list else list(DEFAULT_SCAPY_PORTS)
            self.current_command_str = f"scapy-syn {target_res.targets[0]} -p {','.join(map(str, scapy_ports))}"
            self.advanced_log.append(f"[Start] {self.current_command_str}")
            self.status_bar.showMessage("Scapy scan running...")
            self._set_scanning_state(True)

            worker = ScapyScanWorker(target_res.targets[0], scapy_ports)
            worker.result_signal.connect(self.handle_scan_output)
            worker.log_signal.connect(self.handle_log_message)
            worker.progress_signal.connect(self.progress_bar.setValue)
            worker.completed_signal.connect(self.handle_scan_completed)
            self.active_worker = worker
            worker.start()
            return

        # Nmap scan path
        if not self.nmap_bin:
            self.show_message(
                "Nmap executable was not found on PATH or standard install folders. Please install Nmap."
            )
            return

        ok_flags, extra_flags, flag_err = parse_extra_flags(self.extra_flags_input.text())
        if not ok_flags:
            self.show_message(flag_err)
            return

        nse_list = [s.strip() for s in self.nse_input.text().split(",") if s.strip()]
        fd, xml_path = tempfile.mkstemp(prefix="netvision_", suffix=".xml")
        os.close(fd)

        cmd = build_nmap_command(
            targets=target_res.targets,
            scan_option=scan_option,
            ports_spec=ports_spec,
            nse_scripts=nse_list,
            timing_label=self.timing_combo.currentText(),
            extra_flags=extra_flags,
            verbose=self.detailed_log_checkbox.isChecked(),
            xml_output_path=xml_path,
            nmap_bin=self.nmap_bin,
            include_stats=True,
        )
        self.current_command_str = " ".join(cmd)
        self.advanced_log.append(f"[Start] {self.current_command_str}")
        self.status_bar.showMessage("Nmap scan running...")
        self._set_scanning_state(True)

        worker = NmapScanWorker(cmd, xml_path=xml_path)
        worker.result_signal.connect(self.handle_scan_output)
        worker.log_signal.connect(self.handle_log_message)
        worker.progress_signal.connect(self.progress_bar.setValue)
        worker.completed_signal.connect(self.handle_scan_completed)
        self.active_worker = worker
        worker.start()

    def stop_scan(self) -> None:
        if self.active_worker is not None and self.active_worker.isRunning():
            self.status_bar.showMessage("Stopping scan...")
            self.advanced_log.append("[Action] Stop requested by user.")
            self.active_worker.request_stop()

    def handle_scan_output(self, line: str) -> None:
        self.current_raw_lines.append(line)
        self.result_display.append(line)
        if self.detailed_log_checkbox.isChecked():
            self.advanced_log.append(line)

    def handle_log_message(self, msg: str) -> None:
        self.advanced_log.append(msg)

    def handle_scan_completed(
        self, summary_obj: object, cancelled: bool, error_msg: str
    ) -> None:
        self._set_scanning_state(False)
        summary = summary_obj if isinstance(summary_obj, ScanSummary) else None
        self.current_summary = summary

        if cancelled:
            status_label = "Cancelled"
            self.status_bar.showMessage("Scan cancelled.", 6000)
        elif error_msg and summary is None:
            status_label = "Failed"
            self.status_bar.showMessage(f"Scan failed: {error_msg}", 8000)
        else:
            status_label = "Completed"
            self.status_bar.showMessage("Scan completed.", 6000)

        self.refresh_structured_table()

        raw_text = "\n".join(self.current_raw_lines)
        open_ports_count = 0
        hosts_up = 0
        elapsed = ""
        structured_json = ""
        if summary:
            hosts_up = summary.hosts_up
            elapsed = summary.elapsed_seconds
            open_ports_count = sum(
                1 for h in summary.hosts for p in h.ports if p.state == "open"
            )
            structured_json = json.dumps(summary.to_dict())

        self.history_store.add_scan(
            timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            target=self.current_target,
            scan_type=self.current_scan_type,
            command=self.current_command_str,
            status=status_label,
            elapsed_seconds=elapsed,
            hosts_up=hosts_up,
            open_ports_count=open_ports_count,
            raw_output=raw_text,
            structured_json=structured_json,
        )
        self.refresh_history_table()

        if self.auto_save_checkbox.isChecked() and (raw_text.strip() or summary is not None):
            try:
                saved_path = auto_save_scan(
                    self.scans_dir,
                    self.current_target,
                    self.current_scan_type,
                    raw_text,
                    summary=summary,
                )
                self.advanced_log.append(f"[Auto-Save] Saved report to {saved_path}")
            except Exception as exc:
                self.advanced_log.append(f"[Auto-Save Error] {exc}")

    # ------------------------------------------------------------------
    # Structured Results Table
    # ------------------------------------------------------------------
    def refresh_structured_table(self) -> None:
        self.results_table.setRowCount(0)
        summary = self.current_summary
        if not summary:
            self.kpi_hosts.setText("Hosts Up: 0")
            self.kpi_open.setText("Open Ports: 0")
            self.kpi_high.setText("High Risk: 0")
            self.kpi_elapsed.setText("Elapsed: —")
            return

        open_total = 0
        high_total = 0
        for h in summary.hosts:
            for p in h.ports:
                if p.state == "open":
                    open_total += 1
                if p.risk == "HIGH":
                    high_total += 1

        self.kpi_hosts.setText(f"Hosts Up: {summary.hosts_up}/{summary.hosts_total}")
        self.kpi_open.setText(f"Open Ports: {open_total}")
        self.kpi_high.setText(f"High Risk: {high_total}")
        self.kpi_elapsed.setText(
            f"Elapsed: {summary.elapsed_seconds}s" if summary.elapsed_seconds else "Elapsed: —"
        )

        filter_text = self.results_filter.text().strip().lower()
        show_closed = self.show_closed_cb.isChecked()

        for host in summary.hosts:
            if not host.ports:
                # Host-only row (e.g. Ping Scan)
                row_vals = [
                    host.display_name,
                    "—",
                    "—",
                    host.status,
                    host.status_reason,
                    host.vendor or host.mac_address,
                    "INFO",
                    host.os_name,
                ]
                if filter_text and not any(filter_text in v.lower() for v in row_vals):
                    continue
                self._append_result_row(row_vals, host, None)
                continue

            for port in host.ports:
                if not show_closed and port.state != "open":
                    continue
                scripts_preview = ", ".join(s.id for s in port.scripts)
                os_or_scripts = scripts_preview or host.os_name
                row_vals = [
                    host.display_name,
                    str(port.port),
                    port.protocol,
                    port.state,
                    port.service,
                    port.version_banner,
                    port.risk,
                    os_or_scripts,
                ]
                if filter_text and not any(filter_text in v.lower() for v in row_vals):
                    continue
                self._append_result_row(row_vals, host, port)

    def _append_result_row(self, values: List[str], host, port) -> None:
        row_idx = self.results_table.rowCount()
        self.results_table.insertRow(row_idx)
        for col_idx, text in enumerate(values):
            item = QTableWidgetItem(text)
            item.setData(Qt.UserRole, (host, port))
            if col_idx == 3:
                if text in {"open", "up"}:
                    item.setForeground(QColor("#22c55e"))
                elif text in {"closed", "down"}:
                    item.setForeground(QColor("#ef4444"))
                else:
                    item.setForeground(QColor("#f59e0b"))
            elif col_idx == 6:
                if text == "HIGH":
                    item.setForeground(QColor("#ef4444"))
                elif text == "MEDIUM":
                    item.setForeground(QColor("#f59e0b"))
                elif text == "LOW":
                    item.setForeground(QColor("#22c55e"))
            self.results_table.setItem(row_idx, col_idx, item)

    def on_result_row_selected(self) -> None:
        items = self.results_table.selectedItems()
        if not items:
            return
        data = items[0].data(Qt.UserRole)
        if not data:
            return
        host, port = data
        lines = [f"Host: {host.display_name} | Status: {host.status} ({host.status_reason})"]
        if host.mac_address:
            lines.append(f"MAC: {host.mac_address} ({host.vendor or 'Unknown vendor'})")
        if host.os_name:
            lines.append(f"OS Guess: {host.os_name} ({host.os_accuracy}% accuracy)")
        if port:
            lines.append(
                f"Port {port.port}/{port.protocol}: {port.state} [{port.reason}] | "
                f"Service: {port.service} {port.version_banner} | Risk: {port.risk}"
            )
            for sc in port.scripts:
                lines.append(f"\n[NSE {sc.id}]\n{sc.output}")
        for sc in host.host_scripts:
            lines.append(f"\n[Host NSE {sc.id}]\n{sc.output}")
        self.port_details_box.setPlainText("\n".join(lines))

    # ------------------------------------------------------------------
    # History & Diff
    # ------------------------------------------------------------------
    def refresh_history_table(self) -> None:
        records = self.history_store.list_scans(search=self.history_search.text())
        self.history_table.setRowCount(0)
        for rec in records:
            r = self.history_table.rowCount()
            self.history_table.insertRow(r)
            vals = [
                str(rec.id),
                rec.timestamp,
                rec.target,
                rec.scan_type,
                rec.status,
                str(rec.hosts_up),
                str(rec.open_ports_count),
            ]
            for c, val in enumerate(vals):
                item = QTableWidgetItem(val)
                item.setData(Qt.UserRole, rec.id)
                self.history_table.setItem(r, c, item)

    def _selected_history_ids(self) -> List[int]:
        ids: List[int] = []
        seen = set()
        for idx in self.history_table.selectionModel().selectedRows():
            item = self.history_table.item(idx.row(), 0)
            if item is not None:
                sid = int(item.data(Qt.UserRole))
                if sid not in seen:
                    seen.add(sid)
                    ids.append(sid)
        return ids

    def load_selected_history(self) -> None:
        ids = self._selected_history_ids()
        if not ids:
            self.show_message("Select a scan from history to load.")
            return
        rec = self.history_store.get_scan(ids[0])
        if not rec:
            return
        self.current_target = rec.target
        self.current_scan_type = rec.scan_type
        self.current_command_str = rec.command
        self.current_raw_lines = rec.raw_output.splitlines() if rec.raw_output else []
        self.result_display.setPlainText(rec.raw_output)

        parsed = rec.parsed_summary()
        self.current_summary = self._summary_from_dict(parsed) if parsed else None
        self.refresh_structured_table()
        self.tab_widget.setCurrentIndex(0)
        self.status_bar.showMessage(f"Loaded historical scan #{rec.id} ({rec.target}).", 5000)

    def _summary_from_dict(self, data: dict) -> ScanSummary:
        from .nmap_runner import HostResult, PortResult, ScriptResult

        hosts = []
        for h in data.get("hosts", []):
            ports = [
                PortResult(
                    port=p["port"],
                    protocol=p["protocol"],
                    state=p["state"],
                    reason=p.get("reason", ""),
                    service=p.get("service", ""),
                    product=p.get("product", ""),
                    version=p.get("version", ""),
                    extrainfo=p.get("extrainfo", ""),
                    risk=p.get("risk", "INFO"),
                    scripts=[ScriptResult(s["id"], s["output"]) for s in p.get("scripts", [])],
                )
                for p in h.get("ports", [])
            ]
            hosts.append(
                HostResult(
                    address=h.get("address", ""),
                    addr_type=h.get("addr_type", "ipv4"),
                    hostnames=h.get("hostnames", []),
                    status=h.get("status", "unknown"),
                    status_reason=h.get("status_reason", ""),
                    mac_address=h.get("mac_address", ""),
                    vendor=h.get("vendor", ""),
                    os_name=h.get("os_name", ""),
                    os_accuracy=h.get("os_accuracy", ""),
                    ports=ports,
                    host_scripts=[
                        ScriptResult(s["id"], s["output"]) for s in h.get("host_scripts", [])
                    ],
                )
            )
        return ScanSummary(
            scanner=data.get("scanner", "nmap"),
            command=data.get("command", ""),
            nmap_version=data.get("nmap_version", ""),
            start_time=data.get("start_time", ""),
            elapsed_seconds=data.get("elapsed_seconds", ""),
            summary_text=data.get("summary_text", ""),
            hosts_up=data.get("hosts_up", 0),
            hosts_down=data.get("hosts_down", 0),
            hosts_total=data.get("hosts_total", 0),
            hosts=hosts,
        )

    def rerun_selected_history(self) -> None:
        ids = self._selected_history_ids()
        if not ids:
            self.show_message("Select a scan from history to re-run.")
            return
        rec = self.history_store.get_scan(ids[0])
        if not rec:
            return
        self.target_input.setText(rec.target)
        idx = self.scan_type.findText(rec.scan_type)
        if idx >= 0:
            self.scan_type.setCurrentIndex(idx)
        self.start_scan()

    def compare_selected_history(self) -> None:
        ids = self._selected_history_ids()
        if len(ids) != 2:
            self.show_message("Select exactly 2 scans in the history table (Ctrl+Click) to compare.")
            return
        older_id, newer_id = min(ids), max(ids)
        rec_old = self.history_store.get_scan(older_id)
        rec_new = self.history_store.get_scan(newer_id)
        if not rec_old or not rec_new:
            return
        diff_text = diff_scans(rec_old, rec_new)
        dlg = QDialog(self)
        dlg.setWindowTitle(f"Scan Diff (#{older_id} vs #{newer_id})")
        dlg.resize(740, 480)
        lay = QVBoxLayout(dlg)
        txt = QTextEdit(dlg)
        txt.setReadOnly(True)
        txt.setFont(QFont("Consolas", 10))
        txt.setPlainText(diff_text)
        lay.addWidget(txt)
        btns = QDialogButtonBox(QDialogButtonBox.Close, dlg)
        btns.rejected.connect(dlg.reject)
        lay.addWidget(btns)
        dlg.exec()

    def delete_selected_history(self) -> None:
        ids = self._selected_history_ids()
        if not ids:
            return
        for sid in ids:
            self.history_store.delete_scan(sid)
        self.refresh_history_table()

    # ------------------------------------------------------------------
    # Network Recon Toolkit
    # ------------------------------------------------------------------
    def run_recon_task(self, task_name: str) -> None:
        if self.recon_worker is not None and self.recon_worker.isRunning():
            self.show_message("A recon task is already running.")
            return
        target = self.recon_target.text().strip() or self.target_input.text().strip()
        if not target:
            self.show_message("Enter a domain or IP address in the Recon input (or main Target box).")
            return
        self.recon_target.setText(target)
        self.recon_output.clear()
        self.recon_output.append(f"Running {task_name.upper()} lookup for {target}...\n")
        self.recon_stop_btn.setEnabled(True)

        worker = ReconWorker(task_name, target)
        worker.line_signal.connect(self.recon_output.append)
        worker.completed_signal.connect(self.on_recon_completed)
        self.recon_worker = worker
        worker.start()

    def stop_recon_task(self) -> None:
        if self.recon_worker is not None and self.recon_worker.isRunning():
            self.recon_worker.request_stop()

    def on_recon_completed(self, task_name: str, full_output: str) -> None:
        self.recon_stop_btn.setEnabled(False)
        if task_name != "traceroute" or not self.recon_output.toPlainText().strip():
            self.recon_output.setPlainText(full_output)
        elif full_output:
            self.recon_output.append("\n[Done]")

    # ------------------------------------------------------------------
    # Export, Clear, Diagnostics, Close
    # ------------------------------------------------------------------
    def clear_results(self) -> None:
        self.result_display.clear()
        self.results_table.setRowCount(0)
        self.port_details_box.clear()
        self.current_raw_lines = []
        self.current_summary = None
        self.progress_bar.setValue(0)
        self.refresh_structured_table()
        self.status_bar.showMessage("Cleared.", 3000)

    def save_results(self) -> None:
        raw_text = self.result_display.toPlainText()
        if not raw_text.strip() and self.current_summary is None:
            self.show_message("No scan results to save!")
            return
        file_path, _ = QFileDialog.getSaveFileName(
            self,
            "Save Scan Report",
            "",
            "HTML Report (*.html);;Text Report (*.txt);;JSON Report (*.json);;CSV Table (*.csv);;All Files (*)",
        )
        if not file_path:
            return
        try:
            save_report_to_file(
                file_path,
                raw_output=raw_text,
                summary=self.current_summary,
                target=self.current_target,
                scan_type=self.current_scan_type,
            )
            QMessageBox.information(self, "Report Saved", f"Saved report to:\n{file_path}")
            self.status_bar.showMessage(f"Saved report: {file_path}", 5000)
        except Exception as exc:
            self.show_message(f"Failed to save report: {exc}")

    def open_scans_folder(self) -> None:
        os.makedirs(self.scans_dir, exist_ok=True)
        QDesktopServices.openUrl(QUrl.fromLocalFile(self.scans_dir))

    def show_diagnostics(self) -> None:
        cap_ok, cap_msg = check_raw_socket_capability()
        nmap_status = f"Found at {self.nmap_bin}\n({self.nmap_version})" if self.nmap_bin else "Not found"
        QMessageBox.information(
            self,
            "Environment Diagnostics",
            f"Nmap:\n{nmap_status}\n\nScapy Raw Sockets:\n{cap_msg}\n\n"
            f"History DB:\n{self.history_store.db_path}\n\n"
            f"Auto-Save Folder:\n{self.scans_dir}",
        )

    def show_about(self) -> None:
        QMessageBox.information(
            self,
            "About NetVision",
            "NetVision v2.0 - Ultimate Nmap & Scapy Scanner\n\n"
            "Features:\n"
            "• Nmap & Scapy SYN scanning with TCP Connect fallback\n"
            "• Structured Host/Port/Risk table & live console stream\n"
            "• Multi-NSE script picker, timing templates & command preview\n"
            "• SQLite persistent scan history & scan diff comparison\n"
            "• DNS, Traceroute, WHOIS/RDAP & Geo-IP Recon toolkit\n"
            "• Export to HTML, JSON, CSV, and TXT",
        )

    def show_message(self, message: str) -> None:
        QMessageBox.warning(self, "NetVision", message)
        self.status_bar.showMessage(f"Warning: {message}", 6000)

    def closeEvent(self, event) -> None:  # noqa: N802
        for worker in (self.active_worker, self.recon_worker):
            if worker is not None and worker.isRunning():
                worker.request_stop()
                worker.wait(2500)
        super().closeEvent(event)


def main() -> int:
    import sys

    app = QApplication.instance() or QApplication(sys.argv)
    window = EnhancedNmapScanner()
    window.show()
    return app.exec()
