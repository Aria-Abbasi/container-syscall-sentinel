"""Sensitive path policy shared by the collector and the scoring engine."""

from __future__ import annotations

import fnmatch

DEFAULT_SENSITIVE_PATTERNS: tuple[str, ...] = (
    "/etc/shadow",
    "/etc/passwd",
    "/etc/sudoers",
    "/var/run/docker.sock",
    "/run/docker.sock",
    "*/.ssh/*",
    "*/.aws/credentials",
)


def is_sensitive_path(path: str | None, patterns: tuple[str, ...] = DEFAULT_SENSITIVE_PATTERNS) -> bool:
    """True when the absolute path matches any configured sensitive glob."""
    if not path:
        return False
    return any(fnmatch.fnmatchcase(path, pattern) for pattern in patterns)
