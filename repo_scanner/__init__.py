"""Static safety scanner for crypto trading bot repos: finds key-stealing patterns without running any code."""
from .scan import clone_and_scan, scan_path, scan_text

__all__ = ["clone_and_scan", "scan_path", "scan_text"]
__version__ = "0.1.0"
