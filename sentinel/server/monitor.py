"""Collector to rule engine to SQLite to SSE pipeline."""

from __future__ import annotations

import asyncio
import logging
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime

from sentinel.collector.base import BaseCollector
from sentinel.config import Settings
from sentinel.containers import ContainerInfo
from sentinel.errors import RuleValidationError, SentinelError
from sentinel.events import ProcessNode, utc_now
from sentinel.rules.engine import Alert, RuleEngine
from sentinel.server.broker import AlertBroker
from sentinel.storage.db import Database

logger = logging.getLogger(__name__)


@dataclass
class PollResult:
    """Outcome of a single collector poll."""

    events: int
    alerts: list[Alert] = field(default_factory=list)
    error: str | None = None
    processes: int = 0


class Monitor:
    """Drive one collector poll at a time and fan results to storage and SSE."""

    def __init__(
        self,
        collector: BaseCollector,
        engine: RuleEngine,
        db: Database,
        broker: AlertBroker,
        settings: Settings,
        ingest_lock: threading.Lock | None = None,
    ) -> None:
        self._collector = collector
        self._engine = engine
        self._db = db
        self._broker = broker
        self._settings = settings
        self._lock = threading.Lock()
        self._ingest_lock = ingest_lock or threading.Lock()
        self._polls = 0
        self._events = 0
        self._alerts = 0
        self._errors = 0
        self._last_poll_at: datetime | None = None
        self._last_error: str | None = None
        self._nodes: list[ProcessNode] = []
        self._containers_refreshed_at = 0.0
        self._running = False
        self.started_at = time.time()

    @property
    def collector(self) -> BaseCollector:
        return self._collector

    @property
    def ingest_lock(self) -> threading.Lock:
        """The lock shared with the HTTP ingest path."""
        return self._ingest_lock

    @property
    def engine(self) -> RuleEngine:
        return self._engine

    def use_collector(self, collector: BaseCollector) -> None:
        """Swap the active backend after an auto-mode startup fallback."""
        with self._lock:
            self._collector = collector
            self._nodes = []

    def poll_once(self) -> PollResult:
        try:
            events = self._collector.collect()
        except SentinelError as exc:
            self._record_error(str(exc))
            logger.warning("collector poll failed", extra={"context": {"error": str(exc)}})
            return PollResult(events=0, error=str(exc))

        alerts: list[Alert] = []
        with self._ingest_lock:
            engine_snapshot = self._engine.snapshot_state()
            try:
                alerts = self._engine.evaluate(events)
                self._db.record_ingest(events, alerts)
            except SentinelError as exc:
                self._engine.restore_state(engine_snapshot)
                self._record_error(str(exc))
                logger.warning("pipeline step failed", extra={"context": {"error": str(exc)}})
                return PollResult(events=len(events), alerts=alerts, error=str(exc))
            except Exception:
                self._engine.restore_state(engine_snapshot)
                raise

        for alert in alerts:
            try:
                self._broker.publish(alert.as_dict())
            except Exception:
                logger.exception(
                    "alert publish failed",
                    extra={"context": {"alert_id": alert.id}},
                )

        try:
            nodes = self._collector.snapshot()
        except SentinelError as exc:
            logger.warning("process snapshot failed", extra={"context": {"error": str(exc)}})
            nodes = []

        with self._lock:
            self._polls += 1
            self._events += len(events)
            self._alerts += len(alerts)
            self._last_poll_at = utc_now()
            self._last_error = None
            self._nodes = nodes
        self._refresh_containers()
        return PollResult(
            events=len(events),
            alerts=alerts,
            error=None,
            processes=len(nodes),
        )

    async def run(self, stop_event: asyncio.Event) -> None:
        """Poll until the stop event fires, yielding to the event loop between polls."""
        self._running = True
        logger.info(
            "monitor loop started",
            extra={"context": {"collector": self._collector.name, "interval": self._settings.poll_interval}},
        )
        try:
            while not stop_event.is_set():
                try:
                    await asyncio.to_thread(self.poll_once)
                except Exception:
                    self._record_error("unexpected monitor failure")
                    logger.exception("unexpected monitor failure")
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=self._settings.poll_interval)
                except TimeoutError:
                    continue
        finally:
            self._running = False
            logger.info("monitor loop stopped")

    def tree(self) -> list[ProcessNode]:
        with self._lock:
            nodes = list(self._nodes)
        if nodes:
            return nodes
        try:
            return self._collector.snapshot()
        except SentinelError as exc:
            logger.warning("process snapshot failed", extra={"context": {"error": str(exc)}})
            return []

    def stats(self) -> dict[str, object]:
        with self._lock:
            return {
                "running": self._running,
                "polls": self._polls,
                "events": self._events,
                "alerts": self._alerts,
                "errors": self._errors,
                "processes": len(self._nodes),
                "last_poll_at": self._last_poll_at.isoformat(timespec="milliseconds")
                if self._last_poll_at
                else None,
                "last_error": self._last_error,
                "uptime_seconds": round(time.time() - self.started_at, 3),
            }

    def _record_error(self, message: str) -> None:
        with self._lock:
            self._errors += 1
            self._last_error = message

    def _refresh_containers(self) -> None:
        now = time.monotonic()
        if now - self._containers_refreshed_at < self._settings.container_refresh_seconds:
            return
        self._containers_refreshed_at = now
        infos: list[ContainerInfo] = []
        for record in self._db.list_containers():
            try:
                infos.append(ContainerInfo.from_record(record))
            except RuleValidationError:
                logger.warning(
                    "skipping invalid container record",
                    extra={"context": {"container_id": record.get("id")}},
                )
        self._engine.containers.replace(infos)
