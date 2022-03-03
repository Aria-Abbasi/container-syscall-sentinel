"""REST and SSE endpoints for events, alerts, rules, containers, and processes."""

from __future__ import annotations

import asyncio
import hmac
import logging
import time
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from starlette.responses import StreamingResponse

from sentinel import __version__
from sentinel.config import Settings
from sentinel.containers import ContainerInfo
from sentinel.errors import AuthenticationError, NotFoundError, RequestError
from sentinel.events import Event
from sentinel.rules.engine import RuleEngine
from sentinel.rules.schema import Rule
from sentinel.server.broker import AlertBroker
from sentinel.server.monitor import Monitor
from sentinel.server.schemas import (
    AlertOut,
    AlertPage,
    BatchIn,
    ContainerIn,
    ContainerOut,
    EventOut,
    EventPage,
    HealthOut,
    IngestResponse,
    ProcessNodeOut,
    ProcessResponse,
    RuleListOut,
    RuleOut,
    RuleUpdate,
    StatsOut,
    VersionOut,
)
from sentinel.server.sse import alert_event_stream
from sentinel.storage.db import Database

logger = logging.getLogger(__name__)

_SEVERITY_PATTERN = "^(low|medium|high|critical)$"


def require_auth(request: Request) -> None:
    """Enforce the optional bearer token in constant time when configured."""
    settings: Settings = request.app.state.settings
    expected = settings.api_token
    if expected is None:
        return
    header = request.headers.get("authorization", "")
    provided = header[7:].strip() if header.lower().startswith("bearer ") else ""
    if not provided or not hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8")):
        raise AuthenticationError("a valid bearer token is required")


def _db(request: Request) -> Database:
    return request.app.state.db


def _engine(request: Request) -> RuleEngine:
    return request.app.state.engine


def _broker(request: Request) -> AlertBroker:
    return request.app.state.broker


def _monitor(request: Request) -> Monitor:
    return request.app.state.monitor


public_router = APIRouter(prefix="/api", tags=["system"])
router = APIRouter(prefix="/api", tags=["sentinel"], dependencies=[Depends(require_auth)])


def _request_id(request: Request) -> str | None:
    return getattr(request.state, "request_id", None)


def _event_out(row: dict[str, Any]) -> EventOut:
    payload = {key: value for key, value in row.items() if key != "id"}
    return EventOut.model_validate(payload)


def _rule_out(rule: Rule) -> RuleOut:
    return RuleOut(
        id=rule.id,
        name=rule.name,
        description=rule.description,
        kind=rule.kind.value,
        severity=rule.severity.value,
        score=rule.base_score,
        enabled=rule.enabled,
        tags=list(rule.tags),
        match=rule.match.model_dump(mode="json", exclude_defaults=True),
        allowlist=[
            entry.model_dump(mode="json", exclude_defaults=True) for entry in rule.allowlist
        ],
        aggregation=rule.aggregation.model_dump(mode="json"),
    )


@public_router.get("/health", response_model=HealthOut)
def health(request: Request) -> HealthOut:
    state = request.app.state
    database_ok = state.db.ping()
    return HealthOut(
        status="ok" if database_ok else "degraded",
        version=__version__,
        collector=state.collector.name,
        database_ok=database_ok,
        uptime_seconds=round(time.time() - state.started_at, 3),
        monitor=state.monitor.stats(),
    )


@public_router.get("/version", response_model=VersionOut)
def version() -> VersionOut:
    return VersionOut(name="container-syscall-sentinel", version=__version__, api_version="1")


@router.post("/events", response_model=IngestResponse, status_code=201)
def ingest_event(event: Event, request: Request) -> IngestResponse:
    return _ingest(request, [event])


@router.post("/events/batch", response_model=IngestResponse, status_code=201)
def ingest_batch(payload: BatchIn, request: Request) -> IngestResponse:
    settings: Settings = request.app.state.settings
    if len(payload.events) > settings.max_batch_events:
        raise RequestError(
            "batch exceeds the configured maximum",
            details={"received": len(payload.events), "maximum": settings.max_batch_events},
        )
    return _ingest(request, payload.events)


def _ingest(request: Request, events: list[Event]) -> IngestResponse:
    state = request.app.state
    unique = {event.event_id: event for event in events}
    with state.ingest_lock:
        new_events = [
            event for event in unique.values() if not state.db.event_exists(event.event_id)
        ]
        if not new_events:
            return IngestResponse(accepted=0, alerts=[])
        snapshot = state.engine.snapshot_state()
        try:
            alerts = state.engine.evaluate(new_events)
            accepted = state.db.record_ingest(new_events, alerts)
        except Exception:
            state.engine.restore_state(snapshot)
            raise
    for alert in alerts:
        try:
            state.broker.publish(alert.as_dict())
        except Exception:
            logger.exception(
                "alert publish failed",
                extra={"context": {"alert_id": alert.id, "request_id": _request_id(request)}},
            )
    logger.info(
        "ingested events",
        extra={
            "context": {
                "accepted": accepted,
                "alerts": len(alerts),
                "request_id": _request_id(request),
            }
        },
    )
    return IngestResponse(
        accepted=accepted,
        alerts=[AlertOut.model_validate(alert.as_dict()) for alert in alerts],
    )


@router.get("/events", response_model=EventPage)
def list_events(
    request: Request,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0, le=1_000_000),
    kind: str | None = Query(default=None, max_length=16),
    container_id: str | None = Query(default=None, max_length=128),
) -> EventPage:
    items, total = _db(request).list_events(
        limit=limit, offset=offset, kind=kind, container_id=container_id
    )
    return EventPage(
        items=[_event_out(item) for item in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/alerts/stream")
async def stream_alerts(
    request: Request,
    replay: int = Query(default=20, ge=0, le=200),
) -> StreamingResponse:
    state = request.app.state
    rows = await asyncio.to_thread(state.db.recent_alerts, replay) if replay else []
    generator = alert_event_stream(
        request,
        _broker(request),
        state.settings.sse_heartbeat_seconds,
        rows,
    )
    return StreamingResponse(
        generator,
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.get("/alerts", response_model=AlertPage)
def list_alerts(
    request: Request,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0, le=1_000_000),
    severity: str | None = Query(default=None, pattern=_SEVERITY_PATTERN),
    container_id: str | None = Query(default=None, max_length=128),
    rule_id: str | None = Query(default=None, max_length=64),
    min_score: float | None = Query(default=None, ge=0, le=100),
) -> AlertPage:
    items, total = _db(request).list_alerts(
        limit=limit,
        offset=offset,
        severity=severity,
        container_id=container_id,
        rule_id=rule_id,
        min_score=min_score,
    )
    return AlertPage(
        items=[AlertOut.model_validate(item) for item in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/alerts/{alert_id}", response_model=AlertOut)
def get_alert(alert_id: str, request: Request) -> AlertOut:
    record = _db(request).get_alert(alert_id)
    if record is None:
        raise NotFoundError("alert not found", details={"alert_id": alert_id})
    return AlertOut.model_validate(record)


@router.get("/rules", response_model=RuleListOut)
def list_rules(request: Request) -> RuleListOut:
    engine = _engine(request)
    ruleset = engine.ruleset
    return RuleListOut(
        version=ruleset.version,
        scoring=ruleset.scoring.model_dump(mode="json"),
        rules=[_rule_out(rule) for rule in ruleset.rules],
    )


@router.patch("/rules/{rule_id}", response_model=RuleOut)
def update_rule(rule_id: str, payload: RuleUpdate, request: Request) -> RuleOut:
    engine = _engine(request)
    rule = engine.set_enabled(rule_id, payload.enabled)
    if rule is None:
        raise NotFoundError("rule not found", details={"rule_id": rule_id})
    if not _db(request).set_rule_enabled(rule_id, payload.enabled):
        _db(request).upsert_rules([rule])
        _db(request).set_rule_enabled(rule_id, payload.enabled)
    logger.info(
        "rule toggled",
        extra={
            "context": {
                "rule_id": rule_id,
                "enabled": payload.enabled,
                "request_id": _request_id(request),
            }
        },
    )
    return _rule_out(rule)


@router.get("/containers", response_model=list[ContainerOut])
def list_containers(request: Request) -> list[ContainerOut]:
    return [ContainerOut.model_validate(item) for item in _db(request).list_containers()]


@router.post("/containers", response_model=ContainerOut, status_code=201)
def register_container(payload: ContainerIn, request: Request) -> ContainerOut:
    info = ContainerInfo(
        id=payload.id,
        name=payload.name,
        image=payload.image,
        labels=payload.labels,
    )
    record = _db(request).upsert_container(info)
    _engine(request).containers.register(info)
    logger.info(
        "container registered",
        extra={
            "context": {
                "container_id": info.id,
                "name": info.name,
                "request_id": _request_id(request),
            }
        },
    )
    return ContainerOut.model_validate(record)


@router.get("/stats", response_model=StatsOut)
def stats(request: Request) -> StatsOut:
    payload = _db(request).stats()
    return StatsOut(
        **payload,
        engine=_engine(request).stats.as_dict(),
        monitor=_monitor(request).stats(),
    )


@router.get("/processes", response_model=ProcessResponse)
def list_processes(request: Request) -> ProcessResponse:
    nodes = [
        ProcessNodeOut.model_validate(node.model_dump(mode="json"))
        for node in _monitor(request).tree()
    ]
    generated_at = datetime.now(UTC).isoformat(timespec="milliseconds")
    return ProcessResponse(generated_at=generated_at, count=len(nodes), nodes=nodes)
