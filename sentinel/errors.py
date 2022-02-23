"""Typed errors shared by collectors, rules, storage, and the HTTP layer."""

from __future__ import annotations

from typing import Any


class SentinelError(Exception):
    """Base class for every error this service raises deliberately."""

    code = "sentinel_error"
    http_status = 500

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or {}

    def to_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.details:
            payload["details"] = self.details
        return payload


class ConfigError(SentinelError):
    """Raised when an environment variable cannot be coerced or is invalid."""

    code = "invalid_configuration"
    http_status = 500


class CollectorError(SentinelError):
    """Base class for collector failures."""

    code = "collector_error"
    http_status = 503


class CollectorUnavailable(CollectorError):
    """A collector backend cannot run on this host (missing bcc, no root, ...)."""

    code = "collector_unavailable"
    http_status = 503


# The eBPF tracer raises Unavailable; the alias keeps that public name stable.
Unavailable = CollectorUnavailable


class ProcParseError(SentinelError):
    """A /proc file did not match the documented kernel format."""

    code = "proc_parse_error"
    http_status = 500


class RuleError(SentinelError):
    """Base class for rule configuration problems."""

    code = "rule_error"
    http_status = 400


class RuleValidationError(RuleError):
    """A rule pack failed schema validation."""

    code = "rule_validation_error"


class StorageError(SentinelError):
    """The SQLite store could not complete an operation."""

    code = "storage_error"
    http_status = 500


class RequestError(SentinelError):
    """A request was syntactically valid but violated a service limit."""

    code = "invalid_request"
    http_status = 422


class NotFoundError(SentinelError):
    """A requested alert, rule, or container does not exist."""

    code = "not_found"
    http_status = 404


class AuthenticationError(SentinelError):
    """The optional bearer token is missing or wrong."""

    code = "unauthorized"
    http_status = 401
