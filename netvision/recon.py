"""Network Reconnaissance utilities: DNS/Reverse DNS, Traceroute, RDAP/WHOIS, Geo-IP."""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import subprocess
import urllib.error
import urllib.request
from typing import Callable, Optional


def _resolve_to_ip(target: str) -> str:
    try:
        ipaddress.ip_address(target)
        return target
    except ValueError:
        return socket.gethostbyname(target)


def dns_lookup(target: str) -> str:
    """Perform forward and reverse DNS resolution plus nslookup records if available."""
    target = target.strip()
    if not target:
        return "Please enter a domain name or IP address."

    lines = [f"DNS & Reverse DNS Lookup for: {target}", "=" * 54]
    try:
        ipaddress.ip_address(target)
        is_ip = True
    except ValueError:
        is_ip = False

    if is_ip:
        try:
            host, aliases, addrs = socket.gethostbyaddr(target)
            lines.append(f"PTR / Hostname : {host}")
            if aliases:
                lines.append(f"Aliases        : {', '.join(aliases)}")
            lines.append(f"Addresses      : {', '.join(addrs)}")
        except socket.herror as exc:
            lines.append(f"Reverse DNS (PTR): Not found ({exc})")
    else:
        try:
            infos = socket.getaddrinfo(target, None)
            ipv4s = sorted({info[4][0] for info in infos if info[0] == socket.AF_INET})
            ipv6s = sorted({info[4][0] for info in infos if info[0] == socket.AF_INET6})
            lines.append(f"IPv4 (A)       : {', '.join(ipv4s) if ipv4s else 'None'}")
            lines.append(f"IPv6 (AAAA)    : {', '.join(ipv6s) if ipv6s else 'None'}")
            for ip in ipv4s[:3]:
                try:
                    ptr = socket.gethostbyaddr(ip)[0]
                except socket.herror:
                    ptr = "No PTR record"
                lines.append(f"Reverse ({ip}): {ptr}")
        except socket.gaierror as exc:
            lines.append(f"Resolution failed: {exc}")

    return "\n".join(lines)


def run_traceroute(
    target: str,
    max_hops: int = 20,
    stop_requested: Optional[Callable[[], bool]] = None,
    on_line: Optional[Callable[[str], None]] = None,
) -> str:
    """Execute system tracert (Windows) or traceroute (Unix) streaming output."""
    target = target.strip()
    if not target:
        return "Please enter a target host or IP."

    if os.name == "nt":
        cmd = ["tracert", "-d", "-h", str(max_hops), "-w", "1000", target]
    else:
        cmd = ["traceroute", "-n", "-m", str(max_hops), "-w", "1", target]

    kwargs = {}
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW

    collected = []
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
        **kwargs,
    )
    assert proc.stdout is not None
    try:
        for line in iter(proc.stdout.readline, ""):
            if stop_requested and stop_requested():
                proc.terminate()
                break
            clean = line.rstrip()
            if clean:
                collected.append(clean)
                if on_line:
                    on_line(clean)
        proc.wait(timeout=5)
    except Exception:
        proc.kill()
    return "\n".join(collected)


def _fetch_json(url: str, timeout: float = 6.0) -> dict:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "NetVision/2.0 (Network Scanner)"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def rdap_whois_lookup(target: str) -> str:
    """Query public RDAP (Registration Data Access Protocol) for an IP or domain."""
    target = target.strip()
    if not target:
        return "Please enter a domain name or IP address."

    try:
        ipaddress.ip_address(target)
        url = f"https://rdap.org/ip/{target}"
        kind = "IP"
    except ValueError:
        url = f"https://rdap.org/domain/{target}"
        kind = "Domain"

    try:
        data = _fetch_json(url)
    except urllib.error.HTTPError as exc:
        return f"RDAP/WHOIS query returned HTTP {exc.code} for {target}."
    except Exception as exc:
        return f"RDAP/WHOIS lookup failed (network may be unavailable): {exc}"

    lines = [f"RDAP / WHOIS ({kind}) for: {target}", "=" * 54]
    for key in ("handle", "name", "ldhName", "type", "country", "startAddress", "endAddress"):
        if data.get(key):
            lines.append(f"{key:15}: {data[key]}")

    if data.get("status"):
        lines.append(f"{'status':15}: {', '.join(data['status'])}")

    for event in data.get("events", []):
        lines.append(f"event ({event.get('eventAction', '')}): {event.get('eventDate', '')}")

    for ent in data.get("entities", [])[:5]:
        roles = ", ".join(ent.get("roles", []))
        handle = ent.get("handle", "")
        lines.append(f"entity [{roles}]: {handle}")

    return "\n".join(lines)


def geoip_lookup(target: str) -> str:
    """Resolve target and query ip-api.com for Geo-IP & ASN metadata."""
    target = target.strip()
    if not target:
        return "Please enter an IP address or hostname."

    try:
        ip = _resolve_to_ip(target)
    except socket.gaierror as exc:
        return f"Could not resolve '{target}': {exc}"

    ip_obj = ipaddress.ip_address(ip)
    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
        return (
            f"Target: {target} ({ip})\n"
            f"Note: {ip} is a private/loopback/link-local address; public Geo-IP data does not apply."
        )

    try:
        data = _fetch_json(
            f"http://ip-api.com/json/{ip}?fields=status,message,country,regionName,city,zip,lat,lon,timezone,isp,org,as,query"
        )
    except Exception as exc:
        return f"Geo-IP lookup failed (network may be unavailable): {exc}"

    if data.get("status") != "success":
        return f"Geo-IP lookup failed for {ip}: {data.get('message', 'unknown error')}"

    fields = [
        ("IP Address", data.get("query")),
        ("Country", data.get("country")),
        ("Region", data.get("regionName")),
        ("City", data.get("city")),
        ("Coordinates", f"{data.get('lat')}, {data.get('lon')}"),
        ("Timezone", data.get("timezone")),
        ("ISP", data.get("isp")),
        ("Organization", data.get("org")),
        ("ASN", data.get("as")),
    ]
    lines = [f"Geo-IP & ASN Lookup for: {target}", "=" * 54]
    for label, val in fields:
        if val:
            lines.append(f"{label:14}: {val}")
    return "\n".join(lines)
