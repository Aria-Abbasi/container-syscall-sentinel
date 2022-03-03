"""FastAPI service layer: REST, SSE streaming, and the polling monitor."""

from __future__ import annotations

from sentinel.server.app import create_app

__all__ = ["create_app"]
