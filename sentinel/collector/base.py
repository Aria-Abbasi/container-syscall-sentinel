"""Collector interface shared by the eBPF tracer and the /proc poller."""

from __future__ import annotations

from abc import ABC, abstractmethod

from sentinel.events import Event, ProcessNode


class BaseCollector(ABC):
    """A source of normalized events plus a process-tree snapshot."""

    name: str = "base"

    @abstractmethod
    def start(self) -> None:
        """Prepare kernel probes or polling state."""

    @abstractmethod
    def stop(self) -> None:
        """Release every held resource."""

    @abstractmethod
    def collect(self) -> list[Event]:
        """Return events observed since the previous call."""

    def snapshot(self) -> list[ProcessNode]:
        """Return the current process table when the backend can provide it."""
        return []

    @property
    def running(self) -> bool:
        return bool(getattr(self, "_running", False))
