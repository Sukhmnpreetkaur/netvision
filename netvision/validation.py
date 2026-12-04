"""Target, port, and option validation utilities for NetVision."""

from __future__ import annotations

import ipaddress
import re
import shlex
from dataclasses import dataclass
from typing import List, Tuple

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*"
    r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$"
)

# Nmap-style range: 192.168.1.1-50 or 192.168.1-5.1-254
_NMAP_OCTET_RANGE_RE = re.compile(
    r"^(\d{1,3}(?:-\d{1,3})?)\.(\d{1,3}(?:-\d{1,3})?)\.(\d{1,3}(?:-\d{1,3})?)\.(\d{1,3}(?:-\d{1,3})?)$"
)


@dataclass(frozen=True)
class TargetParseResult:
    valid: bool
    targets: List[str]
    error: str = ""


def _is_valid_single_ip(token: str) -> bool:
    try:
        ipaddress.ip_address(token)
        return True
    except ValueError:
        return False


def _is_valid_cidr(token: str) -> bool:
    if "/" not in token:
        return False
    try:
        ipaddress.ip_network(token, strict=False)
        return True
    except ValueError:
        return False


def _is_valid_nmap_octet_range(token: str) -> bool:
    match = _NMAP_OCTET_RANGE_RE.match(token)
    if not match:
        return False
    has_range = False
    for group in match.groups():
        if "-" in group:
            has_range = True
            start_s, end_s = group.split("-", 1)
            start_v, end_v = int(start_s), int(end_s)
            if not (0 <= start_v <= 255 and 0 <= end_v <= 255 and start_v <= end_v):
                return False
        else:
            if not (0 <= int(group) <= 255):
                return False
    return has_range


def _expand_full_ip_range(token: str) -> List[str] | None:
    """Expand full IPv4 range like '192.168.1.1-192.168.1.10' if valid."""
    if token.count("-") != 1:
        return None
    left, right = [part.strip() for part in token.split("-", 1)]
    try:
        start_ip = ipaddress.IPv4Address(left)
        end_ip = ipaddress.IPv4Address(right)
    except ValueError:
        return None
    if int(end_ip) < int(start_ip):
        return None
    if int(end_ip) - int(start_ip) > 65536:
        # Guard against accidentally huge expansions
        return None
    # Convert to Nmap-friendly range if in same /24, otherwise expand list up to 1024
    s_parts = left.split(".")
    e_parts = right.split(".")
    if s_parts[:3] == e_parts[:3]:
        return [f"{s_parts[0]}.{s_parts[1]}.{s_parts[2]}.{s_parts[3]}-{e_parts[3]}"]
    if int(end_ip) - int(start_ip) <= 1024:
        return [str(ipaddress.IPv4Address(i)) for i in range(int(start_ip), int(end_ip) + 1)]
    return None


def _is_valid_hostname(token: str) -> bool:
    if not token or token.startswith("-") or token.endswith("-"):
        return False
    if token.lower() == "localhost":
        return True
    if "." not in token:
        # Allow single-label local hostnames (alphanumeric/hyphen) if not purely numeric
        return bool(_HOSTNAME_RE.match(token)) and not token.isdigit()
    # Disallow purely numeric dotted strings like 999.999.999.999
    if all(part.isdigit() for part in token.split(".")):
        return False
    return bool(_HOSTNAME_RE.match(token))


def parse_targets(raw_target: str, scan_option: str = "") -> TargetParseResult:
    """Parse and validate target string into a list of Nmap-ready target tokens.

    Supports:
    - Single IPv4 / IPv6
    - Domain names and 'localhost'
    - CIDR subnets (e.g., 192.168.1.0/24)
    - Nmap IP ranges (e.g., 192.168.1.1-50) or full IP ranges (192.168.1.1-192.168.1.50)
    - Multiple comma- and/or space-separated targets
    """
    cleaned = raw_target.strip()
    if not cleaned:
        return TargetParseResult(False, [], "Target cannot be empty.")

    # Split on whitespace and commas
    raw_tokens = [tok.strip() for tok in re.split(r"[\s,]+", cleaned) if tok.strip()]
    if not raw_tokens:
        return TargetParseResult(False, [], "Target cannot be empty.")

    if scan_option == "Multiple Targets Scan" and len(raw_tokens) < 2:
        return TargetParseResult(
            False,
            [],
            "Multiple Targets Scan expects 2 or more targets separated by spaces or commas.",
        )

    parsed_tokens: List[str] = []
    for tok in raw_tokens:
        if tok.startswith("-"):
            return TargetParseResult(
                False, [], f"Invalid target '{tok}': targets cannot start with '-'."
            )
        if _is_valid_single_ip(tok):
            parsed_tokens.append(tok)
        elif _is_valid_cidr(tok):
            parsed_tokens.append(tok)
        elif _is_valid_nmap_octet_range(tok):
            parsed_tokens.append(tok)
        elif "-" in tok and _expand_full_ip_range(tok) is not None:
            expanded = _expand_full_ip_range(tok)
            assert expanded is not None
            parsed_tokens.extend(expanded)
        elif _is_valid_hostname(tok):
            parsed_tokens.append(tok)
        else:
            return TargetParseResult(
                False,
                [],
                f"Invalid target '{tok}'. Enter a valid IP, hostname, CIDR (e.g. 192.168.1.0/24), or range (e.g. 192.168.1.1-50).",
            )

    if scan_option == "Subnet Scan" and not any("/" in t for t in parsed_tokens):
        return TargetParseResult(
            False,
            [],
            "Subnet Scan requires CIDR notation (e.g., 192.168.1.0/24).",
        )

    if scan_option == "Range of IPs Scan" and not any("-" in t for t in parsed_tokens) and len(parsed_tokens) == 1:
        return TargetParseResult(
            False,
            [],
            "Range of IPs Scan requires an IP range (e.g., 192.168.1.1-50 or 192.168.1.1-192.168.1.50).",
        )

    return TargetParseResult(True, parsed_tokens)


def parse_ports(ports_str: str) -> Tuple[bool, List[int], str, str]:
    """Validate and parse port specification (supports single ports and ranges).

    Examples: '80,443,8000-8010' -> (True, [80, 443, 8000, ...], '80,443,8000-8010', '')
    Returns (valid, expanded_port_list, normalized_nmap_spec, error_message).
    """
    cleaned = ports_str.strip()
    if not cleaned:
        return False, [], "", "Port specification cannot be empty."

    parts = [p.strip() for p in cleaned.split(",") if p.strip()]
    if not parts:
        return False, [], "", "Port specification cannot be empty."

    ports_set: set[int] = set()
    normalized_parts: List[str] = []

    for part in parts:
        if "-" in part:
            bounds = part.split("-")
            if len(bounds) != 2 or not bounds[0].strip().isdigit() or not bounds[1].strip().isdigit():
                return False, [], "", f"Invalid port range '{part}'. Use start-end (e.g., 8000-8080)."
            start_p = int(bounds[0].strip())
            end_p = int(bounds[1].strip())
            if not (1 <= start_p <= 65535 and 1 <= end_p <= 65535 and start_p <= end_p):
                return False, [], "", f"Port range '{part}' must be within 1-65535 with start <= end."
            if end_p - start_p > 10000 and len(parts) > 10:
                pass
            ports_set.update(range(start_p, min(end_p + 1, start_p + 65536)))
            normalized_parts.append(f"{start_p}-{end_p}")
        else:
            if not part.isdigit():
                return False, [], "", f"Invalid port '{part}'. Ports must be numbers between 1 and 65535."
            port_num = int(part)
            if not (1 <= port_num <= 65535):
                return False, [], "", f"Port '{port_num}' out of range (1-65535)."
            ports_set.add(port_num)
            normalized_parts.append(str(port_num))

    return True, sorted(ports_set), ",".join(normalized_parts), ""


def parse_extra_flags(extra_flags: str) -> Tuple[bool, List[str], str]:
    """Safely tokenize extra Nmap CLI flags without shell execution."""
    cleaned = extra_flags.strip()
    if not cleaned:
        return True, [], ""
    try:
        tokens = shlex.split(cleaned)
    except ValueError as exc:
        return False, [], f"Malformed extra flags: {exc}"

    # Block output-redirection flags that would conflict with NetVision's own -oX handling
    blocked = {"-oN", "-oX", "-oG", "-oA", "-oS", "--iflist"}
    for tok in tokens:
        if tok in blocked:
            return False, [], f"Flag '{tok}' is managed automatically by NetVision."
    return True, tokens, ""
