# NetVision - Ultimate Nmap & Scapy Network Scanner (v2.0)

## Description
NetVision is a desktop GUI network scanning and reconnaissance application built with Python, PySide6, Nmap, and Scapy. It provides structured host/port/risk tables, live Nmap/Scapy streaming output, multi-NSE script selection, persistent SQLite scan history with diff comparison, a built-in network recon toolkit, and multi-format reporting.

## Features
- **Nmap & Scapy Engine**:
  - Supports host discovery, multiple targets, IP ranges, CIDR subnets, ping scans, service/version detection (`-sV`), OS detection (`-O`), aggressive (`-A`), specific ports & port ranges, all ports (`-p-`), SYN stealth (`-sS`), TCP Connect (`-sT`), UDP (`-sU`), vulnerability audit (`--script vuln`), and Scapy TCP SYN scan (with automatic TCP Connect fallback when raw sockets/Npcap are unavailable).
  - Real-time Nmap progress parsing (`--stats-every`) and cooperative scan cancellation (`Stop Scan`).
- **Multi-NSE Scripts & Timing Templates**:
  - Multi-select NSE script picker dialog, custom flags input, `-T0` to `-T5` timing templates, and live CLI command preview.
- **Structured Results & Risk Highlighting**:
  - Interactive host/port table with state coloring, version banners, risk badges (`HIGH`, `MEDIUM`, `LOW`), filtering, and NSE/OS detail pane.
- **Persistent SQLite History & Scan Diff**:
  - Automatically stores completed scans in `netvision_history.db`, supports search, reload, re-run, and side-by-side comparison (`diff`) between two scans.
- **Network Recon Toolkit**:
  - Asynchronous DNS / Reverse DNS, Traceroute, WHOIS / RDAP, and Geo-IP & ASN lookups.
- **Multi-Format Reports & Auto-Save**:
  - Export to **HTML**, **JSON**, **CSV**, and **TXT**, plus optional auto-save to `./scans/`.
- **Cyber Dark & Clean Light Themes** + dockable live execution log.

## Installation

### Prerequisites
- Python 3.10+
- [Nmap](https://nmap.org/download.html) installed and available on `PATH` (or standard installation directory)
- *(Optional for raw Scapy SYN scans on Windows)*: [Npcap](https://npcap.com/) + Administrator privileges

### Setup
```bash
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux/macOS:
# source .venv/bin/activate

pip install -r requirements.txt
```

## Usage
```bash
python net-vision.py
```

## Running Tests
```bash
pytest -v
```
