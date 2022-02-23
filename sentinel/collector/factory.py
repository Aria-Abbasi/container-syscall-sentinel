"""Select the best collector backend for the current host and settings."""

from __future__ import annotations

from sentinel.collector.base import BaseCollector
from sentinel.collector.ebpf_tracer import EBPFCollector, bcc_available
from sentinel.collector.proc_fallback import ProcCollector
from sentinel.config import Settings


def build_collector(settings: Settings) -> BaseCollector:
    """Return an unstarted collector according to SENTINEL_COLLECTOR.

    auto prefers eBPF and silently falls back when bcc cannot load; proc and
    ebpf force a specific backend so a misconfigured deployment fails loudly.
    """
    if settings.collector == "proc":
        return ProcCollector(
            proc_root=settings.proc_root,
            poll_interval=settings.poll_interval,
            sensitive_paths=settings.sensitive_paths,
        )
    if settings.collector == "ebpf":
        return EBPFCollector(cgroup_refresh_seconds=settings.container_refresh_seconds)
    if bcc_available():
        return EBPFCollector(cgroup_refresh_seconds=settings.container_refresh_seconds)
    return ProcCollector(
        proc_root=settings.proc_root,
        poll_interval=settings.poll_interval,
        sensitive_paths=settings.sensitive_paths,
    )
