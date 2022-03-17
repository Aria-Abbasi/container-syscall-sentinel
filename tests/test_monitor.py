"""Tests for the collector to engine to store to SSE pipeline."""

from __future__ import annotations

import asyncio
import threading
import time

import httpx
import pytest
from sentinel.collector.base import BaseCollector
from sentinel.collector.proc_fallback import ProcCollector
from sentinel.config import Settings
from sentinel.containers import ContainerInfo, ContainerRegistry
from sentinel.errors import ProcParseError, StorageError
from sentinel.rules.engine import RuleEngine
from sentinel.rules.loader import load_default_ruleset
from sentinel.server.broker import AlertBroker
from sentinel.server.monitor import Monitor
from sentinel.storage.db import Database

from tests.support import CONTAINER_HEX, exec_event


class StaticCollector(BaseCollector):
    name = "static"

    def __init__(self, events, snapshot_error=None) -> None:
        self.events = list(events)
        self.snapshot_error = snapshot_error
        self._running = False

    def start(self) -> None:
        self._running = True

    def stop(self) -> None:
        self._running = False

    def collect(self):
        return list(self.events)

    def snapshot(self):
        if self.snapshot_error is not None:
            raise self.snapshot_error
        return []


class CountingCollector(BaseCollector):
    name = "counting"

    def __init__(self) -> None:
        self.calls = 0
        self._running = False

    def start(self) -> None:
        self._running = True

    def stop(self) -> None:
        self._running = False

    def collect(self):
        self.calls += 1
        return []


@pytest.fixture
def monitor_stack(tmp_path):
    settings = Settings.from_env({}).with_overrides(
        db_path=tmp_path / "monitor.db",
        monitor_enabled=False,
        web_dist=None,
        poll_interval=0.01,
        container_refresh_seconds=1.0,
    )
    database = Database(settings.db_path)
    broker = AlertBroker(queue_size=16)
    ruleset = load_default_ruleset()
    registry = ContainerRegistry(
        [ContainerInfo(id=CONTAINER_HEX, name="web-frontend", image="nginx:1.25")]
    )
    engine = RuleEngine(ruleset, registry)
    yield settings, database, broker, engine
    database.close()


def build_monitor(settings, database, broker, engine, collector) -> Monitor:
    return Monitor(collector, engine, database, broker, settings)


async def test_poll_once_persists_alerts_and_publishes(proc_root, monitor_stack) -> None:
    settings, database, broker, engine = monitor_stack
    collector = ProcCollector(proc_root=proc_root, emit_initial=True)
    monitor = build_monitor(settings, database, broker, engine, collector)
    queue = broker.subscribe()
    result = monitor.poll_once()
    assert result.error is None
    assert result.events == 5
    assert result.processes == 2
    assert {alert.rule_id for alert in result.alerts} == {
        "interactive-shell-in-web",
        "sensitive-credential-read",
        "unexpected-outbound-connection",
    }
    alerts, total = database.list_alerts()
    assert total == 3
    assert database.list_events()[1] == 5
    frame = await asyncio.wait_for(queue.get(), timeout=1)
    assert "\nevent: alert\n" in frame
    assert "interactive-shell-in-web" in frame or "sensitive-credential-read" in frame
    assert monitor.stats()["polls"] == 1
    assert monitor.stats()["events"] == 5
    assert broker.subscriber_count == 1
    broker.unsubscribe(queue)


async def test_poll_once_records_collector_errors(tmp_path, monitor_stack) -> None:
    settings, database, broker, engine = monitor_stack
    collector = ProcCollector(proc_root=tmp_path / "missing")
    monitor = build_monitor(settings, database, broker, engine, collector)
    result = monitor.poll_once()
    assert result.error is not None
    assert result.events == 0
    assert monitor.stats()["errors"] == 1
    assert monitor.stats()["last_error"] is not None


def test_snapshot_failure_after_commit_keeps_engine_state(monitor_stack) -> None:
    settings, database, broker, engine = monitor_stack
    event = exec_event(
        event_id="snapshot-failure-0001", container_id=CONTAINER_HEX, comm="bash"
    )
    collector = StaticCollector(
        [event], snapshot_error=ProcParseError("proc entry vanished")
    )
    monitor = build_monitor(settings, database, broker, engine, collector)
    result = monitor.poll_once()
    assert result.error is None
    assert result.processes == 0
    assert database.list_events()[1] == 1
    assert database.list_alerts()[1] == 1
    assert engine.stats.events_seen == 1
    assert engine.stats.alerts_created == 1


async def test_monitor_and_api_share_the_ingest_lock(build_app, monkeypatch) -> None:
    monitor_event = exec_event(event_id="monitor-race-0001", comm="sleep", container_id=None)
    collector = StaticCollector([monitor_event])
    application = build_app(collector=collector)
    api_event_id = "api-race-0001"
    started = threading.Event()
    original = application.state.db.record_ingest

    def flaky_record(events, alerts):
        if any(event.event_id == api_event_id for event in events):
            started.set()
            time.sleep(0.2)
            raise StorageError("simulated commit failure")
        return original(events, alerts)

    monkeypatch.setattr(application.state.db, "record_ingest", flaky_record)
    transport = httpx.ASGITransport(app=application)
    async with httpx.AsyncClient(transport=transport, base_url="http://sentinel.test") as client:
        api_call = asyncio.create_task(
            client.post(
                "/api/events",
                json={
                    "event_id": api_event_id,
                    "kind": "exec",
                    "pid": 777,
                    "ppid": 1,
                    "uid": 1000,
                    "comm": "sleep",
                },
            )
        )
        for _ in range(200):
            if started.is_set():
                break
            await asyncio.sleep(0.005)
        assert started.is_set()
        monitor_call = asyncio.create_task(
            asyncio.to_thread(application.state.monitor.poll_once)
        )
        response = await asyncio.wait_for(api_call, timeout=5)
        assert response.status_code == 500
        result = await asyncio.wait_for(monitor_call, timeout=5)

    assert result.error is None
    events, total_events = application.state.db.list_events()
    assert total_events == 1
    assert events[0]["event_id"] == "monitor-race-0001"
    assert application.state.engine.stats.events_seen == 1
    assert application.state.engine.stats.matches == 0


def test_tree_returns_process_nodes(proc_root, monitor_stack) -> None:
    settings, database, broker, engine = monitor_stack
    collector = ProcCollector(proc_root=proc_root, emit_initial=False)
    monitor = build_monitor(settings, database, broker, engine, collector)
    nodes = monitor.tree()
    assert {node.pid for node in nodes} == {100, 101}
    assert monitor.stats()["processes"] == 0


async def test_run_loop_polls_until_stop(monitor_stack) -> None:
    settings, database, broker, engine = monitor_stack
    collector = CountingCollector()
    monitor = build_monitor(settings, database, broker, engine, collector)
    stop_event = asyncio.Event()
    task = asyncio.create_task(monitor.run(stop_event))
    deadline = asyncio.get_running_loop().time() + 5
    while collector.calls < 3 and asyncio.get_running_loop().time() < deadline:
        await asyncio.sleep(0.01)
    stop_event.set()
    await asyncio.wait_for(task, timeout=5)
    assert collector.calls >= 3
    stats = monitor.stats()
    assert stats["running"] is False
    assert stats["polls"] >= 3
