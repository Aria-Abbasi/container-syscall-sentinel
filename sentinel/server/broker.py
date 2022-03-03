"""Thread-safe fan-out broker for server-sent alert frames."""

from __future__ import annotations

import asyncio
import json
import threading
from typing import Any


def encode_frame(event: str, data: dict[str, Any], event_id: str | None = None) -> str:
    """Encode one SSE frame; JSON payloads are always single-line."""
    lines: list[str] = []
    if event_id:
        lines.append("id: " + event_id)
    lines.append("event: " + event)
    payload = json.dumps(data, separators=(",", ":"), default=str)
    for line in payload.splitlines() or [""]:
        lines.append("data: " + line)
    return "\n".join(lines) + "\n\n"


def heartbeat_frame(sequence: int) -> str:
    """SSE comment used to keep proxies and browsers from closing the stream."""
    return ": heartbeat " + str(sequence) + "\n\n"


class AlertBroker:
    """Deliver alert frames to every SSE subscriber with bounded backlogs.

    publish() may be called from a FastAPI thread-pool worker or from the
    asyncio monitor task, so it schedules queue writes on each subscriber's
    own event loop via call_soon_threadsafe.
    """

    def __init__(self, queue_size: int = 256) -> None:
        self._queue_size = max(1, queue_size)
        self._subscribers: dict[int, tuple[asyncio.AbstractEventLoop, asyncio.Queue[str]]] = {}
        self._next_id = 0
        self._lock = threading.Lock()
        self._published = 0

    @property
    def subscriber_count(self) -> int:
        with self._lock:
            return len(self._subscribers)

    @property
    def queue_size(self) -> int:
        return self._queue_size

    @property
    def published(self) -> int:
        with self._lock:
            return self._published

    def subscribe(self) -> asyncio.Queue[str]:
        queue: asyncio.Queue[str] = asyncio.Queue(maxsize=self._queue_size)
        loop = asyncio.get_running_loop()
        with self._lock:
            subscriber_id = self._next_id
            self._next_id += 1
            self._subscribers[subscriber_id] = (loop, queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue[str]) -> None:
        with self._lock:
            for subscriber_id, (_, candidate) in list(self._subscribers.items()):
                if candidate is queue:
                    del self._subscribers[subscriber_id]
                    break

    def publish(self, alert: dict[str, Any]) -> int:
        frame = encode_frame("alert", alert, alert.get("id"))
        with self._lock:
            self._published += 1
            subscribers = list(self._subscribers.values())
        try:
            running: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        delivered = 0
        for loop, queue in subscribers:
            if loop.is_closed():
                continue
            if running is loop:
                self._enqueue(queue, frame)
            else:
                try:
                    loop.call_soon_threadsafe(self._enqueue, queue, frame)
                except RuntimeError:
                    continue
            delivered += 1
        return delivered

    @staticmethod
    def _enqueue(queue: asyncio.Queue[str], frame: str) -> None:
        while queue.full():
            try:
                queue.get_nowait()
            except asyncio.QueueEmpty:
                break
        try:
            queue.put_nowait(frame)
        except asyncio.QueueFull:
            return
