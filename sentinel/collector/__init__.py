"""Collector backends: unprivileged /proc polling and optional eBPF tracing."""

from __future__ import annotations

from sentinel.collector.base import BaseCollector
from sentinel.collector.factory import build_collector
from sentinel.collector.proc_fallback import ProcCollector

__all__ = ["BaseCollector", "ProcCollector", "build_collector"]
