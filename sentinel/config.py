"""Environment-driven configuration with strict, fail-fast validation.

Every variable in ENV_KEYS is read by Settings.from_env; the test suite asserts
that .env.example documents exactly this set so the documentation cannot drift.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path

from sentinel.errors import ConfigError
from sentinel.paths import DEFAULT_SENSITIVE_PATTERNS as DEFAULT_SENSITIVE_PATHS

_TRUE = frozenset({"1", "true", "yes", "on"})
_FALSE = frozenset({"0", "false", "no", "off"})

ENV_KEYS: tuple[str, ...] = (
    "SENTINEL_DB_PATH",
    "SENTINEL_RULES_PATH",
    "SENTINEL_COLLECTOR",
    "SENTINEL_PROC_ROOT",
    "SENTINEL_POLL_INTERVAL",
    "SENTINEL_MONITOR_ENABLED",
    "SENTINEL_HOST",
    "SENTINEL_PORT",
    "SENTINEL_LOG_LEVEL",
    "SENTINEL_LOG_FORMAT",
    "SENTINEL_SSE_HEARTBEAT_SECONDS",
    "SENTINEL_SSE_QUEUE_SIZE",
    "SENTINEL_API_TOKEN",
    "SENTINEL_CORS_ORIGINS",
    "SENTINEL_MAX_BATCH_EVENTS",
    "SENTINEL_SENSITIVE_PATHS",
    "SENTINEL_WEB_DIST",
    "SENTINEL_CONTAINER_REFRESH_SECONDS",
)

_LOG_LEVELS = frozenset({"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"})
_COLLECTORS = frozenset({"auto", "proc", "ebpf"})


def _present(env: Mapping[str, str], key: str) -> str | None:
    raw = env.get(key)
    if raw is None:
        return None
    value = raw.strip()
    return value or None


def _read_str(env: Mapping[str, str], key: str, default: str) -> str:
    value = _present(env, key)
    return default if value is None else value


def _read_optional_path(env: Mapping[str, str], key: str, default: str | None) -> Path | None:
    if key in env:
        value = env[key].strip()
        if value == "":
            return None
        return Path(value).expanduser()
    if default is None:
        return None
    return Path(default).expanduser()


def _read_bool(env: Mapping[str, str], key: str, default: bool) -> bool:
    value = _present(env, key)
    if value is None:
        return default
    lowered = value.lower()
    if lowered in _TRUE:
        return True
    if lowered in _FALSE:
        return False
    raise ConfigError(f"{key} must be a boolean (true/false/1/0/yes/no), got {value!r}")


def _read_float(
    env: Mapping[str, str],
    key: str,
    default: float,
    *,
    minimum: float,
    maximum: float,
) -> float:
    value = _present(env, key)
    if value is None:
        return default
    try:
        parsed = float(value)
    except ValueError as exc:
        raise ConfigError(f"{key} must be a number, got {value!r}") from exc
    if parsed < minimum or parsed > maximum:
        raise ConfigError(f"{key} must be between {minimum} and {maximum}, got {parsed}")
    return parsed


def _read_int(
    env: Mapping[str, str],
    key: str,
    default: int,
    *,
    minimum: int,
    maximum: int,
) -> int:
    value = _present(env, key)
    if value is None:
        return default
    try:
        parsed = int(value)
    except ValueError as exc:
        raise ConfigError(f"{key} must be an integer, got {value!r}") from exc
    if parsed < minimum or parsed > maximum:
        raise ConfigError(f"{key} must be between {minimum} and {maximum}, got {parsed}")
    return parsed


def _read_csv(env: Mapping[str, str], key: str, default: tuple[str, ...]) -> tuple[str, ...]:
    value = _present(env, key)
    if value is None:
        return default
    items = tuple(part.strip() for part in value.split(",") if part.strip())
    return items or default


@dataclass(frozen=True)
class Settings:
    """Validated runtime configuration for collectors, storage, and the API."""

    db_path: Path = Path("./sentinel.db")
    rules_path: Path | None = None
    collector: str = "auto"
    proc_root: Path = Path("/proc")
    poll_interval: float = 2.0
    monitor_enabled: bool = True
    host: str = "127.0.0.1"
    port: int = 8000
    log_level: str = "INFO"
    log_format: str = "json"
    sse_heartbeat_seconds: float = 15.0
    sse_queue_size: int = 256
    api_token: str | None = None
    cors_origins: tuple[str, ...] = ("http://127.0.0.1:5173", "http://localhost:5173")
    max_batch_events: int = 500
    sensitive_paths: tuple[str, ...] = DEFAULT_SENSITIVE_PATHS
    web_dist: Path | None = Path("./web/dist")
    container_refresh_seconds: float = 30.0

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> Settings:
        env = os.environ if environ is None else environ
        collector = _read_str(env, "SENTINEL_COLLECTOR", "auto").lower()
        if collector not in _COLLECTORS:
            raise ConfigError(
                f"SENTINEL_COLLECTOR must be one of {sorted(_COLLECTORS)}, got {collector!r}"
            )
        log_level = _read_str(env, "SENTINEL_LOG_LEVEL", "INFO").upper()
        if log_level not in _LOG_LEVELS:
            raise ConfigError(
                f"SENTINEL_LOG_LEVEL must be one of {sorted(_LOG_LEVELS)}, got {log_level!r}"
            )
        log_format = _read_str(env, "SENTINEL_LOG_FORMAT", "json").lower()
        if log_format not in {"json", "text"}:
            raise ConfigError("SENTINEL_LOG_FORMAT must be 'json' or 'text'")

        token = _present(env, "SENTINEL_API_TOKEN")
        if token is not None and len(token) < 8:
            raise ConfigError("SENTINEL_API_TOKEN must be at least 8 characters when set")

        origins = _read_csv(
            env,
            "SENTINEL_CORS_ORIGINS",
            ("http://127.0.0.1:5173", "http://localhost:5173"),
        )
        for origin in origins:
            if not origin.startswith(("http://", "https://")) or origin.endswith("/"):
                raise ConfigError(
                    "SENTINEL_CORS_ORIGINS entries must be schemeful origins without a trailing slash"
                )

        sensitive = _read_csv(env, "SENTINEL_SENSITIVE_PATHS", DEFAULT_SENSITIVE_PATHS)
        for pattern in sensitive:
            if not (pattern.startswith("/") or pattern.startswith("*")):
                raise ConfigError(
                    "SENTINEL_SENSITIVE_PATHS entries must be absolute paths or glob patterns"
                )

        host = _read_str(env, "SENTINEL_HOST", "127.0.0.1")
        if not host or any(ch.isspace() for ch in host):
            raise ConfigError("SENTINEL_HOST must be a non-empty host without whitespace")

        return cls(
            db_path=_read_optional_path(env, "SENTINEL_DB_PATH", "./sentinel.db") or Path("./sentinel.db"),
            rules_path=_read_optional_path(env, "SENTINEL_RULES_PATH", None),
            collector=collector,
            proc_root=_read_optional_path(env, "SENTINEL_PROC_ROOT", "/proc") or Path("/proc"),
            poll_interval=_read_float(
                env, "SENTINEL_POLL_INTERVAL", 2.0, minimum=0.05, maximum=3600.0
            ),
            monitor_enabled=_read_bool(env, "SENTINEL_MONITOR_ENABLED", True),
            host=host,
            port=_read_int(env, "SENTINEL_PORT", 8000, minimum=1, maximum=65535),
            log_level=log_level,
            log_format=log_format,
            sse_heartbeat_seconds=_read_float(
                env, "SENTINEL_SSE_HEARTBEAT_SECONDS", 15.0, minimum=0.01, maximum=300.0
            ),
            sse_queue_size=_read_int(
                env, "SENTINEL_SSE_QUEUE_SIZE", 256, minimum=1, maximum=100000
            ),
            api_token=token,
            cors_origins=origins,
            max_batch_events=_read_int(
                env, "SENTINEL_MAX_BATCH_EVENTS", 500, minimum=1, maximum=10000
            ),
            sensitive_paths=sensitive,
            web_dist=_read_optional_path(env, "SENTINEL_WEB_DIST", "./web/dist"),
            container_refresh_seconds=_read_float(
                env, "SENTINEL_CONTAINER_REFRESH_SECONDS", 30.0, minimum=1.0, maximum=86400.0
            ),
        )

    def with_overrides(self, **overrides: object) -> Settings:
        return replace(self, **overrides)

    @property
    def auth_enabled(self) -> bool:
        return self.api_token is not None

    def describe(self) -> dict[str, object]:
        """Serializable view safe to log or return; the token is never exposed."""
        return {
            "db_path": str(self.db_path),
            "rules_path": str(self.rules_path) if self.rules_path else None,
            "collector": self.collector,
            "proc_root": str(self.proc_root),
            "poll_interval": self.poll_interval,
            "monitor_enabled": self.monitor_enabled,
            "host": self.host,
            "port": self.port,
            "log_level": self.log_level,
            "log_format": self.log_format,
            "sse_heartbeat_seconds": self.sse_heartbeat_seconds,
            "sse_queue_size": self.sse_queue_size,
            "auth_enabled": self.auth_enabled,
            "api_token": "***" if self.api_token else None,
            "cors_origins": list(self.cors_origins),
            "max_batch_events": self.max_batch_events,
            "sensitive_paths": list(self.sensitive_paths),
            "web_dist": str(self.web_dist) if self.web_dist else None,
            "container_refresh_seconds": self.container_refresh_seconds,
        }
