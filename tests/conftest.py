"""Shared fixtures for the sentinel test suite."""

from __future__ import annotations

from contextlib import asynccontextmanager

import httpx
import pytest
from sentinel.config import Settings
from sentinel.containers import ContainerInfo, ContainerRegistry
from sentinel.rules.engine import RuleEngine
from sentinel.rules.loader import load_default_ruleset
from sentinel.rules.schema import RuleSet
from sentinel.server.app import create_app

from tests.support import CONTAINER_HEX, build_proc_fixture


@pytest.fixture
def base_settings(tmp_path) -> Settings:
    return Settings.from_env({}).with_overrides(
        db_path=tmp_path / "sentinel.db",
        monitor_enabled=False,
        web_dist=None,
        api_token=None,
    )


@pytest.fixture
def ruleset() -> RuleSet:
    return load_default_ruleset()


@pytest.fixture
def registry() -> ContainerRegistry:
    return ContainerRegistry(
        [ContainerInfo(id=CONTAINER_HEX, name="web-frontend", image="nginx:1.25")]
    )


@pytest.fixture
def engine(ruleset: RuleSet, registry: ContainerRegistry) -> RuleEngine:
    return RuleEngine(ruleset, registry)


@pytest.fixture
def proc_root(tmp_path):
    root = tmp_path / "proc"
    root.mkdir()
    build_proc_fixture(root)
    return root


@pytest.fixture
def app(base_settings: Settings):
    application = create_app(base_settings)
    yield application
    application.state.db.close()


@pytest.fixture
async def client(app):
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://sentinel.test") as http_client:
        yield http_client


@pytest.fixture
def build_app(base_settings: Settings):
    applications = []

    def _build(settings_overrides: dict | None = None, **app_kwargs):
        settings = base_settings.with_overrides(**(settings_overrides or {}))
        application = create_app(settings, **app_kwargs)
        applications.append(application)
        return application

    yield _build
    for application in applications:
        application.state.db.close()


@pytest.fixture
def build_client(base_settings: Settings):
    """Build isolated apps with settings overrides or injected collaborators."""
    applications = []

    @asynccontextmanager
    async def _build(settings_overrides: dict | None = None, **app_kwargs):
        settings = base_settings.with_overrides(**(settings_overrides or {}))
        application = create_app(settings, **app_kwargs)
        applications.append(application)
        transport = httpx.ASGITransport(app=application)
        async with httpx.AsyncClient(transport=transport, base_url="http://sentinel.test") as http_client:
            yield http_client

    yield _build
    for application in applications:
        application.state.db.close()
