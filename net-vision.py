"""Entry point for NetVision - Ultimate Nmap & Scapy Network Scanner."""

import sys

from netvision.main_window import EnhancedNmapScanner, main
from netvision.workers import NmapScanWorker as ScanWorker
from netvision.workers import ScapyScanWorker

__all__ = ["EnhancedNmapScanner", "ScanWorker", "ScapyScanWorker", "main"]

if __name__ == "__main__":
    sys.exit(main())
