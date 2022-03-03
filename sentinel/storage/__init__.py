"""SQLite persistence for events, alerts, containers, and rule state."""

from __future__ import annotations

from sentinel.storage.db import SCHEMA_VERSION, Database

__all__ = ["Database", "SCHEMA_VERSION"]
