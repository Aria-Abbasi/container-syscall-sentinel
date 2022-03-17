"""Structured logging tests."""

from __future__ import annotations

import json
import logging

from sentinel.logging_setup import JsonFormatter, TextFormatter, setup_logging


def make_record(level: int = logging.INFO, message: str = "hello %s") -> logging.LogRecord:
    record = logging.LogRecord(
        "sentinel.test",
        level,
        __file__,
        10,
        message,
        ("world",),
        None,
    )
    record.context = {"request_id": "abc123", "status": 200, "level": "ignored"}
    return record


def test_json_formatter_emits_structured_context() -> None:
    payload = json.loads(JsonFormatter().format(make_record()))
    assert payload["level"] == "INFO"
    assert payload["logger"] == "sentinel.test"
    assert payload["message"] == "hello world"
    assert payload["request_id"] == "abc123"
    assert payload["status"] == 200
    assert "T" in payload["ts"]


def test_json_formatter_includes_exception() -> None:
    try:
        raise RuntimeError("boom")
    except RuntimeError:
        record = make_record(logging.ERROR)
        record.exc_info = __import__("sys").exc_info()
    payload = json.loads(JsonFormatter().format(record))
    assert payload["level"] == "ERROR"
    assert "RuntimeError: boom" in payload["exception"]


def test_text_formatter_has_level_and_message() -> None:
    rendered = TextFormatter().format(make_record())
    assert "INFO" in rendered
    assert "hello world" in rendered


def test_setup_logging_is_idempotent() -> None:
    setup_logging("DEBUG", "json")
    setup_logging("INFO", "text")
    root = logging.getLogger()
    assert len(root.handlers) == 1
    assert root.level == logging.INFO
    assert isinstance(root.handlers[0].formatter, TextFormatter)
    for handler in list(root.handlers):
        root.removeHandler(handler)
