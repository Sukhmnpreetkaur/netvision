"""Tests for Nmap command building, progress parsing, XML parsing, and live localhost scan."""

import socket
import subprocess
import tempfile
import threading

from netvision.nmap_runner import (
    build_nmap_command,
    find_nmap_executable,
    parse_nmap_progress,
    parse_nmap_xml,
)

SAMPLE_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sV -p 22,80,23 127.0.0.1" startstr="Fri Dec 04 13:00:00 2026" version="7.993">
  <host>
    <status state="up" reason="localhost-response"/>
    <address addr="127.0.0.1" addrtype="ipv4"/>
    <address addr="AA:BB:CC:DD:EE:FF" addrtype="mac" vendor="TestVendor"/>
    <hostnames><hostname name="localhost" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="9.6"/>
        <script id="ssh-hostkey" output="2048 aa:bb:cc"/>
      </port>
      <port protocol="tcp" portid="23">
        <state state="open" reason="syn-ack"/>
        <service name="telnet"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="closed" reason="reset"/>
        <service name="http"/>
      </port>
    </ports>
    <os><osmatch name="Linux 6.x" accuracy="98"/></os>
  </host>
  <runstats>
    <finished elapsed="1.45" summary="Nmap done at ..."/>
    <hosts up="1" down="0" total="1"/>
  </runstats>
</nmaprun>
"""


def test_build_nmap_command_variants():
    cmd = build_nmap_command(
        targets=["192.168.1.10"],
        scan_option="Service and Version Detection",
        ports_spec="22,80",
        nse_scripts=["http-title", "ssl-cert", "http-title"],
        timing_label="T4 (Aggressive)",
        extra_flags=["-Pn"],
        verbose=True,
        xml_output_path="out.xml",
        nmap_bin="nmap",
        include_stats=True,
    )
    assert cmd == [
        "nmap",
        "-sV",
        "-p",
        "22,80",
        "--script",
        "http-title,ssl-cert",
        "-T4",
        "-v",
        "--stats-every",
        "1s",
        "-Pn",
        "-oX",
        "out.xml",
        "192.168.1.10",
    ]


def test_parse_nmap_progress():
    assert parse_nmap_progress("SYN Scan Timing: About 42.75% done; ETC: 13:01") == 42
    assert parse_nmap_progress("Nmap done: 1 IP address scanned") is None


def test_parse_nmap_xml():
    summary = parse_nmap_xml(SAMPLE_XML, is_file=False)
    assert summary.nmap_version == "7.993"
    assert summary.hosts_up == 1
    assert summary.elapsed_seconds == "1.45"
    assert len(summary.hosts) == 1

    host = summary.hosts[0]
    assert host.address == "127.0.0.1"
    assert host.hostnames == ["localhost"]
    assert host.mac_address == "AA:BB:CC:DD:EE:FF"
    assert host.os_name == "Linux 6.x"
    assert len(host.ports) == 3

    ssh_port = host.ports[0]
    assert ssh_port.port == 22
    assert ssh_port.state == "open"
    assert ssh_port.risk == "MEDIUM"
    assert ssh_port.version_banner == "OpenSSH 9.6"
    assert ssh_port.scripts[0].id == "ssh-hostkey"

    telnet_port = host.ports[1]
    assert telnet_port.risk == "HIGH"


def test_live_nmap_localhost_ephemeral_port():
    nmap_exe = find_nmap_executable()
    assert nmap_exe is not None, "Nmap must be installed for live integration test"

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

    try:
        with tempfile.NamedTemporaryFile(suffix=".xml", delete=False) as tf:
            xml_path = tf.name
        cmd = build_nmap_command(
            targets=["127.0.0.1"],
            scan_option="TCP Connect Scan",
            ports_spec=str(open_port),
            timing_label="T4 (Aggressive)",
            extra_flags=["-Pn"],
            xml_output_path=xml_path,
            nmap_bin=nmap_exe,
            include_stats=False,
        )
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        assert proc.returncode == 0
        summary = parse_nmap_xml(xml_path, is_file=True)
        assert summary.hosts_up == 1
        assert summary.hosts[0].ports[0].port == open_port
        assert summary.hosts[0].ports[0].state == "open"
    finally:
        stop_flag.set()
        srv.close()
        t.join(timeout=2)
