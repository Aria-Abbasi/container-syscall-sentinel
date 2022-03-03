"""FastAPI application factory with lifespan-managed collector and clean errors."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import threading
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.staticfiles import StaticFiles

from sentinel import __version__
from sentinel.collector import build_collector
from sentinel.collector.base import BaseCollector
from sentinel.collector.proc_fallback import ProcCollector
from sentinel.config import Settings
from sentinel.containers import ContainerRegistry
from sentinel.errors import AuthenticationError, CollectorUnavailable, SentinelError
from sentinel.logging_setup import setup_logging
from sentinel.rules.engine import RuleEngine
from sentinel.rules.loader import load_configured_ruleset
from sentinel.rules.schema import RuleSet
from sentinel.server.broker import AlertBroker
from sentinel.server.monitor import Monitor
from sentinel.server.routes import public_router, router
from sentinel.storage.db import Database

logger = logging.getLogger(__name__)


def _request_id(request: Request) -> str | None:
    return getattr(request.state, "request_id", None)


def _error_response(request: Request, status_code: int, payload: dict, headers=None) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"error": {**payload, "request_id": _request_id(request)}},
        headers=headers,
    )


def create_app(
    settings: Settings | None = None,
    *,
    db: Database | None = None,
    ruleset: RuleSet | None = None,
    collector: BaseCollector | None = None,
    broker: AlertBroker | None = None,
) -> FastAPI:
    """Build the API. Every collaborator can be injected for hermetic tests."""
    resolved_settings = settings or Settings.from_env()
    setup_logging(resolved_settings.log_level, resolved_settings.log_format)
    resolved_ruleset = ruleset or load_configured_ruleset(resolved_settings.rules_path)
    database = db or Database(resolved_settings.db_path)
    database.upsert_rules(resolved_ruleset.rules)

    registry = ContainerRegistry.from_records(database.list_containers())
    engine = RuleEngine(resolved_ruleset, registry, resolved_settings.sensitive_paths)
    for record in database.list_rules():
        engine.set_enabled(record["id"], bool(record["enabled"]))

    alert_broker = broker or AlertBroker(resolved_settings.sse_queue_size)
    resolved_collector = collector or build_collector(resolved_settings)
    ingest_lock = threading.Lock()
    monitor = Monitor(
        resolved_collector,
        engine,
        database,
        alert_broker,
        resolved_settings,
        ingest_lock=ingest_lock,
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        stop_event = asyncio.Event()
        collector_started = False
        if resolved_settings.monitor_enabled:
            active_collector = resolved_collector
            try:
                await asyncio.to_thread(active_collector.start)
                collector_started = True
            except Exception as exc:
                if resolved_settings.collector == "auto" and active_collector.name == "ebpf":
                    logger.warning(
                        "eBPF backend failed to load; falling back to the /proc poller",
                        extra={"context": {"error": str(exc)}},
                    )
                    with contextlib.suppress(Exception):
                        await asyncio.to_thread(active_collector.stop)
                    active_collector = ProcCollector(
                        proc_root=resolved_settings.proc_root,
                        poll_interval=resolved_settings.poll_interval,
                        sensitive_paths=resolved_settings.sensitive_paths,
                    )
                    await asyncio.to_thread(active_collector.start)
                    collector_started = True
                    monitor.use_collector(active_collector)
                    app.state.collector = active_collector
                elif isinstance(exc, CollectorUnavailable):
                    logger.warning(
                        "collector unavailable; serving API-only mode",
                        extra={"context": {"error": str(exc), "collector": active_collector.name}},
                    )
                else:
                    logger.exception(
                        "collector failed to start",
                        extra={"context": {"collector": active_collector.name}},
                    )
                    raise
            if collector_started:
                app.state.monitor_task = asyncio.create_task(monitor.run(stop_event))
                logger.info(
                    "monitor task started",
                    extra={"context": {"collector": active_collector.name}},
                )
        try:
            yield
        finally:
            stop_event.set()
            task = getattr(app.state, "monitor_task", None)
            if task is not None:
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    logger.debug("monitor task cancelled")
            if collector_started:
                await asyncio.to_thread(app.state.collector.stop)
            database.close()

    app = FastAPI(
        title="Container Syscall Sentinel",
        version=__version__,
        description="Runtime anomaly detection over eBPF and /proc syscall telemetry.",
        docs_url="/api/docs",
        redoc_url=None,
        openapi_url="/api/openapi.json",
        lifespan=lifespan,
    )

    app.state.settings = resolved_settings
    app.state.ruleset = resolved_ruleset
    app.state.db = database
    app.state.engine = engine
    app.state.collector = resolved_collector
    app.state.broker = alert_broker
    app.state.monitor = monitor
    app.state.started_at = time.time()
    app.state.monitor_task = None
    app.state.ingest_lock = ingest_lock

    @app.middleware("http")
    async def request_logging(request: Request, call_next):
        request_id = request.headers.get("x-request-id") or uuid.uuid4().hex
        request.state.request_id = request_id
        started = time.perf_counter()
        try:
            response = await call_next(request)
        except Exception:
            logger.exception(
                "request failed",
                extra={
                    "context": {
                        "request_id": request_id,
                        "method": request.method,
                        "path": request.url.path,
                    }
                },
            )
            raise
        elapsed = round((time.perf_counter() - started) * 1000, 2)
        response.headers["x-request-id"] = request_id
        logger.info(
            "request",
            extra={
                "context": {
                    "request_id": request_id,
                    "method": request.method,
                    "path": request.url.path,
                    "status": response.status_code,
                    "duration_ms": elapsed,
                }
            },
        )
        return response

    @app.exception_handler(SentinelError)
    async def sentinel_error_handler(request: Request, exc: SentinelError) -> JSONResponse:
        headers = {"WWW-Authenticate": "Bearer"} if isinstance(exc, AuthenticationError) else None
        return _error_response(request, exc.http_status, exc.to_payload(), headers)

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        details = [
            {
                "location": ".".join(str(part) for part in error.get("loc", ())),
                "message": str(error.get("msg", "invalid value")),
                "type": str(error.get("type", "value_error")),
            }
            for error in exc.errors()
        ]
        return _error_response(
            request,
            422,
            {
                "code": "validation_error",
                "message": "request validation failed",
                "details": {"errors": details},
            },
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_error_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = "not_found" if exc.status_code == 404 else "http_error"
        return _error_response(request, exc.status_code, {"code": code, "message": str(exc.detail)})

    app.include_router(public_router)
    app.include_router(router)

    if resolved_settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(resolved_settings.cors_origins),
            allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
            allow_headers=[
                "Authorization",
                "Content-Type",
                "Last-Event-ID",
                "X-Request-ID",
            ],
            expose_headers=["X-Request-ID"],
        )

    dashboard = resolved_settings.web_dist
    if dashboard is not None and dashboard.is_dir() and (dashboard / "index.html").is_file():
        app.mount("/", StaticFiles(directory=str(dashboard), html=True), name="dashboard")
        logger.info("dashboard mounted", extra={"context": {"path": str(dashboard)}})

    return app
