"""SSE broker, generator, and live HTTP stream tests."""

from __future__ import annotations

import asyncio
import json
import socket
import threading
import time
from contextlib import contextmanager

import httpx
import pytest
import uvicorn
from sentinel.config import Settings
from sentinel.server.app import create_app
from sentinel.server.broker import AlertBroker
from sentinel.server.sse import alert_event_stream

from tests.support import CONTAINER_HEX


class FakeRequest:
    """Minimal disconnect probe with scripted answers."""

    def __init__(self, disconnect_after: int | None = None) -> None:
        self.calls = 0
        self.disconnect_after = disconnect_after

    async def is_disconnected(self) -> bool:
        self.calls += 1
        if self.disconnect_after is None:
            return False
        return self.calls > self.disconnect_after


async def collect_stream(stream, frames: list[str]) -> None:
    async for frame in stream:
        frames.append(frame)


async def test_broker_fans_out_to_every_subscriber() -> None:
    broker = AlertBroker(queue_size=4)
    first = broker.subscribe()
    second = broker.subscribe()
    assert broker.publish({"id": "alert-1", "severity": "high"}) == 2
    frame_a = await asyncio.wait_for(first.get(), timeout=1)
    frame_b = await asyncio.wait_for(second.get(), timeout=1)
    assert frame_a == frame_b
    assert frame_a.startswith("id: alert-1\nevent: alert\n")
    payload = json.loads(frame_a.split("data: ", 1)[1].strip())
    assert payload["severity"] == "high"
    broker.unsubscribe(first)
    broker.unsubscribe(second)
    assert broker.subscriber_count == 0


async def test_broker_bounded_queue_keeps_newest_frame() -> None:
    broker = AlertBroker(queue_size=1)
    queue = broker.subscribe()
    broker.publish({"id": "old"})
    broker.publish({"id": "new"})
    frame = await asyncio.wait_for(queue.get(), timeout=1)
    assert '"id":"new"' in frame
    assert broker.published == 2
    broker.unsubscribe(queue)


async def test_broker_publish_is_thread_safe() -> None:
    broker = AlertBroker(queue_size=4)
    queue = broker.subscribe()
    await asyncio.to_thread(broker.publish, {"id": "threaded"})
    frame = await asyncio.wait_for(queue.get(), timeout=1)
    assert '"id":"threaded"' in frame
    broker.unsubscribe(queue)


async def test_stream_yields_alert_heartbeat_and_terminates() -> None:
    broker = AlertBroker(queue_size=8)
    request = FakeRequest(disconnect_after=3)
    stream = alert_event_stream(request, broker, heartbeat_seconds=0.01)
    frames: list[str] = []
    task = asyncio.create_task(collect_stream(stream, frames))
    await asyncio.sleep(0)
    broker.publish({"id": "live-alert", "severity": "critical"})
    await asyncio.wait_for(task, timeout=3)
    assert frames[0] == "retry: 3000\n\n"
    assert frames[1] == ": connected\n\n"
    assert any("event: alert" in frame for frame in frames)
    assert any(frame.startswith(": heartbeat") for frame in frames)
    assert broker.subscriber_count == 0


async def test_stream_replays_alerts_before_live_frames() -> None:
    broker = AlertBroker(queue_size=8)
    request = FakeRequest(disconnect_after=1)
    replay = [{"id": "stored-1", "severity": "high"}]
    stream = alert_event_stream(request, broker, heartbeat_seconds=0.01, replay=replay)
    frames: list[str] = []
    await asyncio.wait_for(collect_stream(stream, frames), timeout=3)
    assert frames[2].startswith("id: stored-1\nevent: alert\n")
    assert frames[3].startswith("event: replay-complete\n")
    assert json.loads(frames[3].split("data: ", 1)[1].strip())["count"] == 1
    assert broker.subscriber_count == 0


async def test_stream_cleans_up_when_cancelled() -> None:
    broker = AlertBroker(queue_size=8)
    request = FakeRequest(disconnect_after=None)
    stream = alert_event_stream(request, broker, heartbeat_seconds=0.05)
    task = asyncio.create_task(collect_stream(stream, []))
    await asyncio.sleep(0.02)
    assert broker.subscriber_count == 1
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert broker.subscriber_count == 0


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


@contextmanager
def running_app(tmp_path):
    settings = Settings.from_env({}).with_overrides(
        db_path=tmp_path / "sse.db",
        monitor_enabled=False,
        web_dist=None,
        api_token=None,
        sse_heartbeat_seconds=0.2,
    )
    application = create_app(settings)
    port = free_port()
    config = uvicorn.Config(
        application,
        host="127.0.0.1",
        port=port,
        log_level="warning",
        lifespan="on",
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 10
        while not server.started:
            if time.monotonic() > deadline:
                raise RuntimeError("uvicorn did not start in time")
            time.sleep(0.02)
        yield "http://127.0.0.1:" + str(port), application
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        application.state.db.close()


def wait_for(predicate, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


def test_http_stream_replays_then_delivers_live_alert(tmp_path) -> None:
    with running_app(tmp_path) as (base_url, application):
        with (
            httpx.Client(base_url=base_url, timeout=10.0, trust_env=False) as client,
            httpx.Client(base_url=base_url, timeout=10.0, trust_env=False) as poster,
        ):
            container = {"id": CONTAINER_HEX, "name": "web-frontend", "image": "nginx:1.25"}
            assert client.post("/api/containers", json=container).status_code == 201
            seeded = client.post(
                "/api/events",
                json={
                    "event_id": "sse-event-0001",
                    "kind": "exec",
                    "pid": 101,
                    "ppid": 1,
                    "uid": 1000,
                    "comm": "bash",
                    "argv": ["bash"],
                    "container_id": CONTAINER_HEX,
                },
            )
            assert seeded.status_code == 201
            assert seeded.json()["alerts"]

            seen_replay = False
            replay_alert = False
            seen_live = False
            seen_heartbeat = False
            started = time.monotonic()
            with client.stream("GET", "/api/alerts/stream") as response:
                assert response.status_code == 200
                assert response.headers["content-type"].startswith("text/event-stream")
                for line in response.iter_lines():
                    if line.startswith(": heartbeat"):
                        seen_heartbeat = True
                    elif line == "event: alert":
                        if seen_replay:
                            seen_live = True
                        else:
                            replay_alert = True
                    elif line == "event: replay-complete":
                        seen_replay = True
                        live = poster.post(
                            "/api/events",
                            json={
                                "event_id": "sse-event-0002",
                                "kind": "open",
                                "pid": 45,
                                "ppid": 1,
                                "uid": 0,
                                "comm": "cat",
                                "path": "/etc/shadow",
                                "container_id": CONTAINER_HEX,
                            },
                        )
                        assert live.status_code == 201
                    if seen_replay and seen_live and seen_heartbeat:
                        break
                    if time.monotonic() - started > 10:
                        break

            assert replay_alert is True
            assert seen_replay is True
            assert seen_live is True
            assert seen_heartbeat is True
            assert wait_for(lambda: application.state.broker.subscriber_count == 0)

            alerts = client.get("/api/alerts")
            assert alerts.status_code == 200
            assert alerts.json()["total"] == 2
