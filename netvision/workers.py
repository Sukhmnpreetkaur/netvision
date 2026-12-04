"""Qt background worker threads for Nmap scans, Scapy scans, and Recon tasks."""

from __future__ import annotations

import os
import subprocess
import tempfile
from typing import List, Optional

from PySide6.QtCore import QThread, Signal

from .nmap_runner import ScanSummary, parse_nmap_progress, parse_nmap_xml
from .recon import dns_lookup, geoip_lookup, rdap_whois_lookup, run_traceroute
from .scapy_scanner import run_scapy_syn_scan


class NmapScanWorker(QThread):
    """Runs an Nmap command asynchronously with live output, progress, and XML parsing."""

    result_signal = Signal(str)
    log_signal = Signal(str)
    progress_signal = Signal(int)
    completed_signal = Signal(object, bool, str)  # (ScanSummary|None, cancelled, error_msg)

    def __init__(self, command: List[str], xml_path: Optional[str] = None) -> None:
        super().__init__()
        self.command = list(command)
        self.xml_path = xml_path
        self._stop_requested = False
        self._process: Optional[subprocess.Popen] = None

    def request_stop(self) -> None:
        self._stop_requested = True
        proc = self._process
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
            except Exception:
                pass

    def run(self) -> None:
        temp_xml_created = False
        xml_path = self.xml_path
        if xml_path is None and "-oX" not in self.command:
            fd, xml_path = tempfile.mkstemp(prefix="netvision_", suffix=".xml")
            os.close(fd)
            temp_xml_created = True
            # Insert -oX <xml_path> before targets? Appending at end is unsafe if targets already there;
            # callers using build_nmap_command pass xml_output_path directly, so only fallback here:
            self.command.insert(1, xml_path)
            self.command.insert(1, "-oX")

        summary: Optional[ScanSummary] = None
        error_msg = ""
        line_count = 0
        saw_real_progress = False

        try:
            kwargs = {}
            if os.name == "nt":
                kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW

            self.log_signal.emit(f"[Nmap] Executing: {' '.join(self.command)}")
            self._process = subprocess.Popen(
                self.command,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                bufsize=1,
                **kwargs,
            )
            assert self._process.stdout is not None

            for raw_line in iter(self._process.stdout.readline, ""):
                if self._stop_requested:
                    break
                line = raw_line.rstrip("\r\n")
                if not line:
                    continue
                line_count += 1
                pct = parse_nmap_progress(line)
                if pct is not None:
                    saw_real_progress = True
                    self.progress_signal.emit(pct)
                    self.log_signal.emit(line)
                else:
                    self.result_signal.emit(line)
                    if not saw_real_progress:
                        # Smooth asymptotic progress until real stats arrive
                        self.progress_signal.emit(min(90, 5 + line_count * 2))

            if self._stop_requested and self._process.poll() is None:
                self._process.terminate()
                try:
                    self._process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self._process.kill()

            rc = self._process.wait()
            if not self._stop_requested:
                if rc != 0:
                    error_msg = f"Nmap exited with status code {rc}."
                    self.log_signal.emit(f"[Warning] {error_msg}")
                self.progress_signal.emit(100)

            if xml_path and os.path.isfile(xml_path) and os.path.getsize(xml_path) > 0:
                try:
                    summary = parse_nmap_xml(xml_path, is_file=True)
                    self.log_signal.emit(
                        f"[Nmap] Parsed XML: {summary.hosts_up} host(s) up."
                    )
                except Exception as exc:
                    self.log_signal.emit(f"[Warning] Could not parse Nmap XML: {exc}")

        except FileNotFoundError:
            error_msg = "Nmap executable was not found. Ensure Nmap is installed and on PATH."
            self.result_signal.emit(f"Error: {error_msg}")
        except Exception as exc:
            error_msg = f"Unexpected error during Nmap scan: {exc}"
            self.result_signal.emit(f"Error: {error_msg}")
        finally:
            if temp_xml_created and xml_path and os.path.isfile(xml_path):
                try:
                    os.remove(xml_path)
                except OSError:
                    pass
            elif xml_path and os.path.isfile(xml_path):
                try:
                    os.remove(xml_path)
                except OSError:
                    pass

        self.completed_signal.emit(summary, self._stop_requested, error_msg)


class ScapyScanWorker(QThread):
    """Runs Scapy TCP SYN scan (with TCP connect fallback) asynchronously."""

    result_signal = Signal(str)
    log_signal = Signal(str)
    progress_signal = Signal(int)
    completed_signal = Signal(object, bool, str)

    def __init__(self, target: str, ports: List[int]) -> None:
        super().__init__()
        self.target = target
        self.ports = list(ports)
        self._stop_requested = False

    def request_stop(self) -> None:
        self._stop_requested = True

    def run(self) -> None:
        summary: Optional[ScanSummary] = None
        error_msg = ""
        try:
            self.log_signal.emit(
                f"[Scapy] Starting TCP SYN scan on {self.target} ({len(self.ports)} port(s))"
            )
            summary = run_scapy_syn_scan(
                target=self.target,
                ports=self.ports,
                stop_requested=lambda: self._stop_requested,
                on_line=self.result_signal.emit,
                on_progress=self.progress_signal.emit,
            )
            if not self._stop_requested:
                self.progress_signal.emit(100)
        except Exception as exc:
            error_msg = str(exc)
            self.result_signal.emit(f"Error: {error_msg}")
            self.log_signal.emit(f"[Scapy Error] {error_msg}")

        self.completed_signal.emit(summary, self._stop_requested, error_msg)


class ReconWorker(QThread):
    """Runs network reconnaissance tasks (DNS, Traceroute, WHOIS/RDAP, Geo-IP)."""

    line_signal = Signal(str)
    completed_signal = Signal(str, str)  # (task_name, full_output)

    def __init__(self, task_name: str, target: str) -> None:
        super().__init__()
        self.task_name = task_name
        self.target = target
        self._stop_requested = False

    def request_stop(self) -> None:
        self._stop_requested = True

    def run(self) -> None:
        output = ""
        try:
            if self.task_name == "dns":
                output = dns_lookup(self.target)
            elif self.task_name == "traceroute":
                output = run_traceroute(
                    self.target,
                    stop_requested=lambda: self._stop_requested,
                    on_line=self.line_signal.emit,
                )
            elif self.task_name == "whois":
                output = rdap_whois_lookup(self.target)
            elif self.task_name == "geoip":
                output = geoip_lookup(self.target)
            else:
                output = f"Unknown recon task: {self.task_name}"
        except Exception as exc:
            output = f"Recon error ({self.task_name}): {exc}"

        self.completed_signal.emit(self.task_name, output)
