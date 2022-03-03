"""Uvicorn factory entry point: uvicorn sentinel.server.main:create_app --factory."""

from __future__ import annotations

from fastapi import FastAPI

from sentinel.config import Settings
from sentinel.server.app import create_app as build_app


def create_app() -> FastAPI:
    """Build the production application from the current environment."""
    return build_app(Settings.from_env())
