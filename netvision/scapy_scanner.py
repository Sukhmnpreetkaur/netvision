"""Scapy TCP SYN scanner with privilege detection and TCP Connect fallback."""

from __future__ import annotations

import os
import socket
import time
from typing import Callable, List, Optional, Tuple

from .nmap_runner import HostResult, PortResult, ScanSummary, assess_port_risk

DEFAULT_SCAPY_PORTS: List[int] = [21, 22, 23, 25, 53, 80, 110, 139, 443, 445, 3306, 3389, 8080]


def resolve_target_ip(target: str) -> str:
    """Resolve a hostname or IP string to an IPv4 address string."""
    return socket.gethostbyname(target)


def check_raw_socket_capability() -> Tuple[bool, str]:
    """Check whether Scapy raw L3 SYN scanning is likely available on this system."""
    if os.name != "nt":
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            return False, "Root privileges are required for raw SYN packet crafting on Unix."
        return True, "Raw socket capability available."

    # On Windows, Scapy L3 sr1 typically requires Npcap/WinPcap + Admin privileges
    try:
        import ctypes

        is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        is_admin = False

    if not is_admin:
        return (
            False,
            "Administrator privileges and Npcap are required for Windows raw TCP SYN scans; "
            "TCP Connect fallback will be used if raw send fails.",
        )

    npcap_dir = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "Npcap")
    if not os.path.isdir(npcap_dir):
        return (
            False,
            "Npcap driver directory not found; TCP Connect fallback will be used if Scapy fails.",
        )
    return True, "Windows Admin + Npcap detected."


def tcp_connect_probe(target_ip: str, port: int, timeout: float = 0.8) -> str:
    """Fallback TCP connect() probe returning 'open', 'closed', or 'filtered'."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        err = sock.connect_ex((target_ip, port))
        if err == 0:
            return "open"
        # Connection refused (10061 on Windows, 111 on Linux) -> closed
        if err in (111, 10061):
            return "closed"
        return "filtered"
    except socket.timeout:
        return "filtered"
    except OSError:
        return "filtered"
    finally:
        sock.close()


def guess_service_name(port: int) -> str:
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return ""


def run_scapy_syn_scan(
    target: str,
    ports: List[int],
    timeout: float = 1.0,
    allow_fallback: bool = True,
    stop_requested: Optional[Callable[[], bool]] = None,
    on_line: Optional[Callable[[str], None]] = None,
    on_progress: Optional[Callable[[int], None]] = None,
) -> ScanSummary:
    """Perform a Scapy TCP SYN scan (with polite RST via send, or TCP Connect fallback)."""
    started = time.time()

    def emit(msg: str) -> None:
        if on_line:
            on_line(msg)

    try:
        target_ip = resolve_target_ip(target)
    except socket.gaierror as exc:
        raise RuntimeError(f"Could not resolve target '{target}': {exc}") from exc

    host_result = HostResult(
        address=target_ip,
        addr_type="ipv4",
        hostnames=[target] if target != target_ip else [],
        status="up",
        status_reason="scapy-probe",
    )

    use_fallback = False
    cap_ok, cap_msg = check_raw_socket_capability()
    if not cap_ok:
        emit(f"[Info] {cap_msg}")
        if allow_fallback:
            use_fallback = True

    scapy_available = False
    IP_cls = TCP_cls = ICMP_cls = sr1_fn = send_fn = None
    if not use_fallback:
        try:
            from scapy.all import ICMP, IP, TCP, conf, send, sr1  # type: ignore

            conf.verb = 0
            IP_cls, TCP_cls, ICMP_cls, sr1_fn, send_fn = IP, TCP, ICMP, sr1, send
            scapy_available = True
        except Exception as exc:
            if not allow_fallback:
                raise RuntimeError(f"Scapy unavailable: {exc}") from exc
            emit(f"[Warning] Scapy raw packet layer unavailable ({exc}). Using TCP Connect fallback.")
            use_fallback = True

    total = max(len(ports), 1)
    for idx, port in enumerate(ports):
        if stop_requested and stop_requested():
            emit("[Cancelled] Scapy scan stopped by user.")
            break

        state = "filtered"
        reason = ""

        if not use_fallback and scapy_available:
            pkt = IP_cls(dst=target_ip) / TCP_cls(dport=port, flags="S")
            try:
                resp = sr1_fn(pkt, timeout=timeout, verbose=0)
                if resp is None:
                    state = "filtered"
                    reason = "no-response"
                elif resp.haslayer(TCP_cls):
                    flags = int(resp.getlayer(TCP_cls).flags)
                    if flags & 0x12 == 0x12:  # SYN+ACK
                        state = "open"
                        reason = "syn-ack"
                        # Send RST politely without waiting for a response
                        rst_pkt = IP_cls(dst=target_ip) / TCP_cls(dport=port, flags="R")
                        send_fn(rst_pkt, verbose=0)
                    elif flags & 0x04:  # RST
                        state = "closed"
                        reason = "reset"
                elif resp.haslayer(ICMP_cls):
                    state = "filtered"
                    reason = "icmp-unreachable"
            except Exception as exc:
                if allow_fallback:
                    emit(
                        f"[Fallback] Raw Scapy packet send failed ({exc}); switching to TCP Connect scan."
                    )
                    use_fallback = True
                else:
                    emit(f"Port {port}/tcp error: {exc}")
                    continue

        if use_fallback:
            state = tcp_connect_probe(target_ip, port, timeout=min(timeout, 0.8))
            reason = "tcp-connect"

        service = guess_service_name(port)
        port_res = PortResult(
            port=port,
            protocol="tcp",
            state=state,
            reason=reason,
            service=service,
            risk=assess_port_risk(port, state, service),
        )
        host_result.ports.append(port_res)

        svc_label = f" ({service})" if service else ""
        emit(f"Port {port}/tcp{svc_label}: {state} [{reason}]")

        if on_progress:
            on_progress(int(((idx + 1) / total) * 100))

    elapsed = f"{time.time() - started:.2f}"
    mode_name = "tcp-connect-fallback" if use_fallback else "scapy-syn"
    summary = ScanSummary(
        scanner=mode_name,
        command=f"{mode_name} {target} ({len(ports)} ports)",
        start_time=time.strftime("%Y-%m-%d %H:%M:%S"),
        elapsed_seconds=elapsed,
        summary_text=f"Scanned {len(host_result.ports)} ports on {target_ip} in {elapsed}s",
        hosts_up=1,
        hosts_down=0,
        hosts_total=1,
        hosts=[host_result],
    )
    return summary
