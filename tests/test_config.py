"""Configuration parsing, validation, and documentation-contract tests."""

from __future__ import annotations

from pathlib import Path

import pytest
from sentinel.config import ENV_KEYS, Settings
from sentinel.errors import ConfigError

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_defaults_are_safe() -> None:
    settings = Settings.from_env({})
    assert settings.collector == "auto"
    assert settings.proc_root == Path("/proc")
    assert settings.poll_interval == 2.0
    assert settings.monitor_enabled is True
    assert settings.port == 8000
    assert settings.api_token is None
    assert settings.auth_enabled is False
    assert settings.log_format == "json"
    assert "*/.ssh/*" in settings.sensitive_paths


def test_every_environment_variable_is_parsed() -> None:
    environ = {
        "SENTINEL_DB_PATH": "/tmp/sentinel-test.db",
        "SENTINEL_RULES_PATH": "/tmp/rules.yaml",
        "SENTINEL_COLLECTOR": "proc",
        "SENTINEL_PROC_ROOT": "/host/proc",
        "SENTINEL_POLL_INTERVAL": "0.5",
        "SENTINEL_MONITOR_ENABLED": "false",
        "SENTINEL_HOST": "0.0.0.0",
        "SENTINEL_PORT": "9001",
        "SENTINEL_LOG_LEVEL": "debug",
        "SENTINEL_LOG_FORMAT": "text",
        "SENTINEL_SSE_HEARTBEAT_SECONDS": "2.5",
        "SENTINEL_SSE_QUEUE_SIZE": "64",
        "SENTINEL_API_TOKEN": "supersecret-token",
        "SENTINEL_CORS_ORIGINS": "https://one.test, https://two.test",
        "SENTINEL_MAX_BATCH_EVENTS": "42",
        "SENTINEL_SENSITIVE_PATHS": "/etc/shadow,*/secrets/*",
        "SENTINEL_WEB_DIST": "/srv/dashboard",
        "SENTINEL_CONTAINER_REFRESH_SECONDS": "5",
    }
    assert set(environ) == set(ENV_KEYS)
    settings = Settings.from_env(environ)
    assert settings.db_path == Path("/tmp/sentinel-test.db")
    assert settings.rules_path == Path("/tmp/rules.yaml")
    assert settings.collector == "proc"
    assert settings.proc_root == Path("/host/proc")
    assert settings.poll_interval == 0.5
    assert settings.monitor_enabled is False
    assert settings.host == "0.0.0.0"
    assert settings.port == 9001
    assert settings.log_level == "DEBUG"
    assert settings.log_format == "text"
    assert settings.sse_heartbeat_seconds == 2.5
    assert settings.sse_queue_size == 64
    assert settings.api_token == "supersecret-token"
    assert settings.cors_origins == ("https://one.test", "https://two.test")
    assert settings.max_batch_events == 42
    assert settings.sensitive_paths == ("/etc/shadow", "*/secrets/*")
    assert settings.web_dist == Path("/srv/dashboard")
    assert settings.container_refresh_seconds == 5.0


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("SENTINEL_POLL_INTERVAL", "fast"),
        ("SENTINEL_POLL_INTERVAL", "0"),
        ("SENTINEL_PORT", "0"),
        ("SENTINEL_PORT", "70000"),
        ("SENTINEL_PORT", "eighty"),
        ("SENTINEL_COLLECTOR", "bpftrace"),
        ("SENTINEL_LOG_LEVEL", "LOUD"),
        ("SENTINEL_LOG_FORMAT", "xml"),
        ("SENTINEL_API_TOKEN", "short"),
        ("SENTINEL_CORS_ORIGINS", "ftp://nope"),
        ("SENTINEL_CORS_ORIGINS", "https://trailing.test/"),
        ("SENTINEL_SENSITIVE_PATHS", "relative/path"),
        ("SENTINEL_SSE_HEARTBEAT_SECONDS", "0"),
        ("SENTINEL_SSE_QUEUE_SIZE", "0"),
        ("SENTINEL_MAX_BATCH_EVENTS", "100000"),
        ("SENTINEL_MONITOR_ENABLED", "maybe"),
        ("SENTINEL_CONTAINER_REFRESH_SECONDS", "0"),
        ("SENTINEL_HOST", "two words"),
    ],
)
def test_invalid_values_raise_config_error(key: str, value: str) -> None:
    with pytest.raises(ConfigError) as excinfo:
        Settings.from_env({key: value})
    assert key in excinfo.value.message


def test_empty_optional_values_become_none() -> None:
    settings = Settings.from_env(
        {
            "SENTINEL_RULES_PATH": "",
            "SENTINEL_API_TOKEN": "   ",
            "SENTINEL_WEB_DIST": "",
        }
    )
    assert settings.rules_path is None
    assert settings.api_token is None
    assert settings.web_dist is None


def test_describe_redacts_the_token() -> None:
    settings = Settings.from_env({"SENTINEL_API_TOKEN": "supersecret-token"})
    described = settings.describe()
    assert described["api_token"] == "***"
    assert described["auth_enabled"] is True
    assert "supersecret-token" not in str(described)


def test_with_overrides_returns_a_copy() -> None:
    settings = Settings.from_env({})
    updated = settings.with_overrides(port=1234, collector="proc")
    assert updated.port == 1234
    assert updated.collector == "proc"
    assert settings.port == 8000


def test_env_example_documents_exactly_the_read_keys() -> None:
    text = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")
    documented = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        key, _, _value = stripped.partition("=")
        documented.append(key.strip())
    assert len(documented) == len(set(documented))
    assert set(documented) == set(ENV_KEYS)
