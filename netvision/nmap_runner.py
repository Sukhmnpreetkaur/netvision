"""Nmap discovery, command building, progress parsing, and XML result parsing."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence

_PROGRESS_RE = re.compile(r"About\s+(\d+(?:\.\d+)?)%\s+done", re.IGNORECASE)

SCAN_TYPE_OPTIONS: List[str] = [
    "Basic Host Discovery",
    "Multiple Targets Scan",
    "Range of IPs Scan",
    "Subnet Scan",
    "Ping Scan (Live Hosts)",
    "Service and Version Detection",
    "Operating System Detection",
    "Aggressive Scan",
    "Specific Ports Scan",
    "Scan All Ports",
    "Stealth Scan (SYN Scan)",
    "TCP Connect Scan",
    "UDP Port Scan (Top 100)",
    "No DNS Resolution",
    "Vulnerability Audit (NSE vuln)",
    "Scapy TCP SYN Scan",
]

PORTS_OPTIONAL_OR_REQUIRED_SCAN_TYPES = {
    "Specific Ports Scan",
    "Scapy TCP SYN Scan",
    "TCP Connect Scan",
    "Service and Version Detection",
    "Stealth Scan (SYN Scan)",
    "Vulnerability Audit (NSE vuln)",
}

PORTS_REQUIRED_SCAN_TYPES = {"Specific Ports Scan"}

PRESET_NSE_SCRIPTS: List[str] = [
    "http-enum",
    "smb-os-discovery",
    "vulners",
    "vuln",
    "ftp-anon",
    "dns-brute",
    "http-sql-injection",
    "ssh-brute",
    "mysql-enum",
    "ssl-cert",
    "http-title",
    "banner",
    "default",
    "safe",
]

TIMING_TEMPLATES: Dict[str, str] = {
    "Default": "",
    "T0 (Paranoid)": "-T0",
    "T1 (Sneaky)": "-T1",
    "T2 (Polite)": "-T2",
    "T3 (Normal)": "-T3",
    "T4 (Aggressive)": "-T4",
    "T5 (Insane)": "-T5",
}

HIGH_RISK_PORTS = {21, 23, 135, 139, 445, 1433, 3389, 5900}
MEDIUM_RISK_PORTS = {22, 25, 53, 80, 110, 143, 3306, 5432, 6379, 8080, 27017}


@dataclass
class ScriptResult:
    id: str
    output: str


@dataclass
class PortResult:
    port: int
    protocol: str
    state: str
    reason: str = ""
    service: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    scripts: List[ScriptResult] = field(default_factory=list)
    risk: str = "INFO"

    @property
    def version_banner(self) -> str:
        parts = [p for p in (self.product, self.version, self.extrainfo) if p]
        return " ".join(parts)


@dataclass
class HostResult:
    address: str
    addr_type: str = "ipv4"
    hostnames: List[str] = field(default_factory=list)
    status: str = "unknown"
    status_reason: str = ""
    mac_address: str = ""
    vendor: str = ""
    os_name: str = ""
    os_accuracy: str = ""
    ports: List[PortResult] = field(default_factory=list)
    host_scripts: List[ScriptResult] = field(default_factory=list)

    @property
    def display_name(self) -> str:
        if self.hostnames:
            return f"{self.address} ({self.hostnames[0]})"
        return self.address


@dataclass
class ScanSummary:
    scanner: str = "nmap"
    command: str = ""
    nmap_version: str = ""
    start_time: str = ""
    elapsed_seconds: str = ""
    summary_text: str = ""
    hosts_up: int = 0
    hosts_down: int = 0
    hosts_total: int = 0
    hosts: List[HostResult] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "scanner": self.scanner,
            "command": self.command,
            "nmap_version": self.nmap_version,
            "start_time": self.start_time,
            "elapsed_seconds": self.elapsed_seconds,
            "summary_text": self.summary_text,
            "hosts_up": self.hosts_up,
            "hosts_down": self.hosts_down,
            "hosts_total": self.hosts_total,
            "hosts": [
                {
                    "address": h.address,
                    "addr_type": h.addr_type,
                    "hostnames": h.hostnames,
                    "status": h.status,
                    "status_reason": h.status_reason,
                    "mac_address": h.mac_address,
                    "vendor": h.vendor,
                    "os_name": h.os_name,
                    "os_accuracy": h.os_accuracy,
                    "ports": [
                        {
                            "port": p.port,
                            "protocol": p.protocol,
                            "state": p.state,
                            "reason": p.reason,
                            "service": p.service,
                            "product": p.product,
                            "version": p.version,
                            "extrainfo": p.extrainfo,
                            "risk": p.risk,
                            "scripts": [{"id": s.id, "output": s.output} for s in p.scripts],
                        }
                        for p in h.ports
                    ],
                    "host_scripts": [{"id": s.id, "output": s.output} for s in h.host_scripts],
                }
                for h in self.hosts
            ],
        }


def find_nmap_executable() -> Optional[str]:
    """Locate the nmap binary on PATH or in standard installation directories."""
    found = shutil.which("nmap")
    if found:
        return found

    candidates = [
        r"C:\Program Files (x86)\Nmap\nmap.exe",
        r"C:\Program Files\Nmap\nmap.exe",
        "/usr/bin/nmap",
        "/usr/local/bin/nmap",
        "/opt/homebrew/bin/nmap",
    ]
    for path in candidates:
        if os.path.isfile(path):
            return path
    return None


def get_nmap_version(nmap_bin: Optional[str] = None) -> str:
    """Return Nmap version string or empty string if unavailable."""
    exe = nmap_bin or find_nmap_executable()
    if not exe:
        return ""
    try:
        kwargs = {}
        if os.name == "nt":
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        res = subprocess.run(
            [exe, "--version"],
            capture_output=True,
            text=True,
            timeout=5,
            **kwargs,
        )
        first_line = (res.stdout or "").splitlines()[0].strip() if res.stdout else ""
        return first_line
    except Exception:
        return ""


def assess_port_risk(port: int, state: str, service: str = "") -> str:
    """Assign a simple heuristic exposure level for open ports."""
    if state != "open":
        return "INFO"
    if port in HIGH_RISK_PORTS or service.lower() in {"telnet", "ftp", "ms-wbt-server", "microsoft-ds", "vnc"}:
        return "HIGH"
    if port in MEDIUM_RISK_PORTS or service.lower() in {"ssh", "http", "mysql", "postgresql", "redis"}:
        return "MEDIUM"
    return "LOW"


def build_nmap_command(
    targets: Sequence[str],
    scan_option: str,
    ports_spec: str = "",
    nse_scripts: Sequence[str] = (),
    timing_label: str = "Default",
    extra_flags: Sequence[str] = (),
    verbose: bool = False,
    xml_output_path: Optional[str] = None,
    nmap_bin: Optional[str] = None,
    include_stats: bool = True,
) -> List[str]:
    """Construct the Nmap CLI argument list for the requested scan configuration."""
    exe = nmap_bin or find_nmap_executable() or "nmap"
    cmd: List[str] = [exe]

    if scan_option == "Basic Host Discovery":
        cmd.append("-sn")
    elif scan_option == "Ping Scan (Live Hosts)":
        cmd.append("-sn")
    elif scan_option == "Service and Version Detection":
        cmd.append("-sV")
    elif scan_option == "Operating System Detection":
        cmd.append("-O")
    elif scan_option == "Aggressive Scan":
        cmd.append("-A")
    elif scan_option == "Specific Ports Scan":
        if ports_spec:
            cmd.extend(["-p", ports_spec])
    elif scan_option == "Scan All Ports":
        cmd.append("-p-")
    elif scan_option == "Stealth Scan (SYN Scan)":
        cmd.append("-sS")
    elif scan_option == "TCP Connect Scan":
        cmd.append("-sT")
    elif scan_option == "UDP Port Scan (Top 100)":
        cmd.extend(["-sU", "--top-ports", "100"])
    elif scan_option == "No DNS Resolution":
        cmd.append("-n")
    elif scan_option == "Vulnerability Audit (NSE vuln)":
        cmd.extend(["-sV", "--script", "vuln"])
    # Multiple Targets Scan, Range of IPs Scan, Subnet Scan run standard scan (or with optional ports)

    if ports_spec and scan_option not in {"Specific Ports Scan", "Scan All Ports", "Ping Scan (Live Hosts)", "Basic Host Discovery"}:
        cmd.extend(["-p", ports_spec])

    # Merge NSE scripts cleanly (preserving uniqueness)
    cleaned_scripts = [s.strip() for s in nse_scripts if s.strip() and s.strip() != "None (Default)"]
    if scan_option == "Vulnerability Audit (NSE vuln)":
        if "vuln" not in cleaned_scripts:
            cleaned_scripts.insert(0, "vuln")
        # Remove the earlier --script vuln so we pass one combined --script flag
        if "--script" in cmd:
            idx = cmd.index("--script")
            del cmd[idx : idx + 2]

    if cleaned_scripts:
        # Deduplicate while preserving order
        unique_scripts = list(dict.fromkeys(cleaned_scripts))
        cmd.extend(["--script", ",".join(unique_scripts)])

    timing_flag = TIMING_TEMPLATES.get(timing_label, "")
    if timing_flag:
        cmd.append(timing_flag)

    if verbose and "-v" not in extra_flags and "-vv" not in extra_flags:
        cmd.append("-v")

    if include_stats:
        cmd.extend(["--stats-every", "1s"])

    if extra_flags:
        cmd.extend(extra_flags)

    if xml_output_path:
        cmd.extend(["-oX", xml_output_path])

    cmd.extend(targets)
    return cmd


def parse_nmap_progress(line: str) -> Optional[int]:
    """Extract integer percentage (0-99) from an Nmap stats line, or None."""
    match = _PROGRESS_RE.search(line)
    if not match:
        return None
    try:
        pct = int(float(match.group(1)))
        return max(0, min(99, pct))
    except ValueError:
        return None


def parse_nmap_xml(xml_source: str, is_file: bool = True) -> ScanSummary:
    """Parse Nmap XML file or XML string into a structured ScanSummary."""
    if is_file:
        tree = ET.parse(xml_source)
        root = tree.getroot()
    else:
        root = ET.fromstring(xml_source)

    summary = ScanSummary(
        scanner=root.attrib.get("scanner", "nmap"),
        command=root.attrib.get("args", ""),
        nmap_version=root.attrib.get("version", ""),
        start_time=root.attrib.get("startstr", ""),
    )

    runstats = root.find("runstats")
    if runstats is not None:
        finished = runstats.find("finished")
        if finished is not None:
            summary.elapsed_seconds = finished.attrib.get("elapsed", "")
            summary.summary_text = finished.attrib.get("summary", "")
        hosts_el = runstats.find("hosts")
        if hosts_el is not None:
            summary.hosts_up = int(hosts_el.attrib.get("up", 0))
            summary.hosts_down = int(hosts_el.attrib.get("down", 0))
            summary.hosts_total = int(hosts_el.attrib.get("total", 0))

    for host_el in root.findall("host"):
        address = ""
        addr_type = "ipv4"
        mac_address = ""
        vendor = ""

        for addr_el in host_el.findall("address"):
            atype = addr_el.attrib.get("addrtype", "")
            if atype in {"ipv4", "ipv6"} and not address:
                address = addr_el.attrib.get("addr", "")
                addr_type = atype
            elif atype == "mac":
                mac_address = addr_el.attrib.get("addr", "")
                vendor = addr_el.attrib.get("vendor", "")

        status_el = host_el.find("status")
        status = status_el.attrib.get("state", "unknown") if status_el is not None else "unknown"
        status_reason = status_el.attrib.get("reason", "") if status_el is not None else ""

        hostnames: List[str] = []
        hostnames_el = host_el.find("hostnames")
        if hostnames_el is not None:
            for hn in hostnames_el.findall("hostname"):
                name = hn.attrib.get("name", "")
                if name and name not in hostnames:
                    hostnames.append(name)

        os_name = ""
        os_accuracy = ""
        os_el = host_el.find("os")
        if os_el is not None:
            osmatch = os_el.find("osmatch")
            if osmatch is not None:
                os_name = osmatch.attrib.get("name", "")
                os_accuracy = osmatch.attrib.get("accuracy", "")

        ports: List[PortResult] = []
        ports_el = host_el.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                port_num = int(port_el.attrib.get("portid", 0))
                proto = port_el.attrib.get("protocol", "tcp")

                state_el = port_el.find("state")
                state = state_el.attrib.get("state", "unknown") if state_el is not None else "unknown"
                reason = state_el.attrib.get("reason", "") if state_el is not None else ""

                service_el = port_el.find("service")
                service = service_el.attrib.get("name", "") if service_el is not None else ""
                product = service_el.attrib.get("product", "") if service_el is not None else ""
                version = service_el.attrib.get("version", "") if service_el is not None else ""
                extrainfo = service_el.attrib.get("extrainfo", "") if service_el is not None else ""

                scripts: List[ScriptResult] = []
                for sc_el in port_el.findall("script"):
                    scripts.append(
                        ScriptResult(
                            id=sc_el.attrib.get("id", ""),
                            output=sc_el.attrib.get("output", ""),
                        )
                    )

                ports.append(
                    PortResult(
                        port=port_num,
                        protocol=proto,
                        state=state,
                        reason=reason,
                        service=service,
                        product=product,
                        version=version,
                        extrainfo=extrainfo,
                        scripts=scripts,
                        risk=assess_port_risk(port_num, state, service),
                    )
                )

        host_scripts: List[ScriptResult] = []
        hs_el = host_el.find("hostscript")
        if hs_el is not None:
            for sc_el in hs_el.findall("script"):
                host_scripts.append(
                    ScriptResult(
                        id=sc_el.attrib.get("id", ""),
                        output=sc_el.attrib.get("output", ""),
                    )
                )

        summary.hosts.append(
            HostResult(
                address=address,
                addr_type=addr_type,
                hostnames=hostnames,
                status=status,
                status_reason=status_reason,
                mac_address=mac_address,
                vendor=vendor,
                os_name=os_name,
                os_accuracy=os_accuracy,
                ports=ports,
                host_scripts=host_scripts,
            )
        )

    if summary.hosts_total == 0 and summary.hosts:
        summary.hosts_total = len(summary.hosts)
        summary.hosts_up = sum(1 for h in summary.hosts if h.status == "up")
        summary.hosts_down = summary.hosts_total - summary.hosts_up

    return summary
