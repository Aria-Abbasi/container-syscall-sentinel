"""Container Syscall Sentinel: runtime anomaly detection for containers.

The package is intentionally import-safe: optional native dependencies such as
bcc are loaded lazily by sentinel.collector.ebpf_tracer and never at package
import time. Importing sentinel must always succeed on a machine without eBPF.
"""

from __future__ import annotations

__version__ = "1.0.0"
__all__ = ["__version__"]
