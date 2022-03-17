"""Lifespan tests: collector startup, auto fallback, and clean shutdown."""

from __future__ import annotations

import pytest
from sentinel.collector.base import BaseCollector
from sentinel.server.app import create_app
from starlette.testclient import TestClient


class RecordingCollector(BaseCollector):
    name = "recording"

    def __init__(self) -> None:
        self.started = False
        self.stopped = False
        self._running = False

    def start(self) -> None:
        self.started = True
        self._running = True

    def stop(self) -> None:
        self.stopped = True
        self._running = False

    def collect(self):
        return []

    def snapshot(self):
        return []


class FailingEBPFCollector(BaseCollector):
    name = "ebpf"

    def start(self) -> None:
        raise RuntimeError("BPF program failed to load: permission denied")

    def stop(self) -> None:
        return None

    def collect(self):
        return []

    def snapshot(self):
        return []


def test_auto_mode_falls_back_to_proc_when_ebpf_load_fails(base_settings) -> None:
    settings = base_settings.with_overrides(
        collector="auto", monitor_enabled=True, poll_interval=0.05
    )
    application = create_app(settings, collector=FailingEBPFCollector())
    with TestClient(application) as client:
        health = client.get("/api/health")
        assert health.status_code == 200
        body = health.json()
        assert body["collector"] == "proc"
        assert body["database_ok"] is True
        assert body["monitor"]["errors"] == 0
        assert client.get("/api/processes").status_code == 200
        fallback = application.state.collector
    assert fallback.name == "proc"
    assert fallback.running is False


def test_lifespan_stops_a_started_collector(base_settings) -> None:
    settings = base_settings.with_overrides(
        collector="proc", monitor_enabled=True, poll_interval=0.05
    )
    collector = RecordingCollector()
    application = create_app(settings, collector=collector)
    with TestClient(application) as client:
        assert client.get("/api/health").status_code == 200
    assert collector.started is True
    assert collector.stopped is True


def test_explicit_ebpf_failure_is_not_silently_downgraded(base_settings) -> None:
    settings = base_settings.with_overrides(
        collector="ebpf", monitor_enabled=True, poll_interval=0.05
    )
    application = create_app(settings, collector=FailingEBPFCollector())
    with pytest.raises(RuntimeError):
        with TestClient(application) as client:
            client.get("/api/health")
