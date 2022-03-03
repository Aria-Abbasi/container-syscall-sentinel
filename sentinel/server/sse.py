"""Server-sent event stream with replay, heartbeat, and clean teardown."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator
from typing import Any, Protocol

from sentinel.server.broker import AlertBroker, encode_frame, heartbeat_frame

logger = logging.getLogger(__name__)


class DisconnectProbe(Protocol):
    """The subset of starlette.Request the stream needs (kept testable)."""

    async def is_disconnected(self) -> bool: ...


async def alert_event_stream(
    request: DisconnectProbe,
    broker: AlertBroker,
    heartbeat_seconds: float,
    replay: list[dict[str, Any]] | None = None,
) -> AsyncIterator[str]:
    """Yield replay frames, live alert frames, and comment heartbeats.

    The generator always unsubscribes in its finally block, including on
    client disconnect and task cancellation, so broker state cannot leak.
    """
    queue = broker.subscribe()
    heartbeat = max(0.01, float(heartbeat_seconds))
    sequence = 0
    pending: asyncio.Task[str] | None = None
    try:
        yield "retry: 3000\n\n"
        yield ": connected\n\n"
        if replay is not None:
            for alert in replay:
                yield encode_frame("alert", alert, alert.get("id"))
            yield encode_frame("replay-complete", {"count": len(replay)})
        while True:
            if await request.is_disconnected():
                break
            if pending is None:
                pending = asyncio.ensure_future(queue.get())
            done, _ = await asyncio.wait({pending}, timeout=heartbeat)
            if not done:
                sequence += 1
                yield heartbeat_frame(sequence)
                continue
            frame = pending.result()
            pending = None
            yield frame
    except asyncio.CancelledError:
        logger.debug("SSE subscriber cancelled")
        raise
    finally:
        if pending is not None and not pending.done():
            pending.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await pending
        broker.unsubscribe(queue)
        logger.debug(
            "SSE subscriber removed",
            extra={"context": {"remaining": broker.subscriber_count}},
        )
