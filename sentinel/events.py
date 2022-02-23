"""Normalized syscall and process telemetry shared by every collector backend."""

from __future__ import annotations

import ipaddress
import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from sentinel.containers import CONTAINER_ID_PATTERN

MAX_PID = 4_194_304
MAX_UID = 4_294_967_295


def utc_now() -> datetime:
    """Timezone-aware UTC clock used as the default event timestamp."""
    return datetime.now(UTC)


class EventKind(StrEnum):
    EXEC = "exec"
    CONNECT = "connect"
    OPEN = "open"
    EXIT = "exit"


class EventSource(StrEnum):
    EBPF = "ebpf"
    PROC = "proc"


def new_event_id() -> str:
    return uuid.uuid4().hex


class Event(BaseModel):
    """One normalized observation from a kernel or /proc collector.

    The same model is produced by the eBPF tracer and the unprivileged /proc
    poller, which is what lets a single YAML rule pack serve both backends.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    event_id: str = Field(default_factory=new_event_id, min_length=8, max_length=64)
    ts: datetime = Field(default_factory=utc_now)
    kind: EventKind
    pid: int = Field(gt=0, le=MAX_PID)
    ppid: int = Field(ge=0, le=MAX_PID)
    uid: int = Field(ge=0, le=MAX_UID)
    comm: str = Field(min_length=1, max_length=64)
    source: EventSource = EventSource.PROC
    container_id: str | None = Field(default=None, max_length=128, pattern=CONTAINER_ID_PATTERN)
    cgroup: str | None = Field(default=None, max_length=1024)
    argv: list[str] = Field(default_factory=list, max_length=256)
    exe: str | None = Field(default=None, max_length=4096)
    dest_ip: str | None = Field(default=None, max_length=64)
    dest_port: int | None = Field(default=None, ge=1, le=65535)
    proto: Literal["tcp", "udp"] | None = None
    path: str | None = Field(default=None, max_length=4096)

    @field_validator("ts")
    @classmethod
    def normalize_timestamp(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp must be timezone-aware")
        return value.astimezone(UTC)

    @field_validator("argv")
    @classmethod
    def validate_argv(cls, value: list[str]) -> list[str]:
        for item in value:
            if len(item) > 4096:
                raise ValueError("argv entries must be at most 4096 characters")
        return value

    @field_validator("dest_ip")
    @classmethod
    def validate_dest_ip(cls, value: str | None) -> str | None:
        if value is None:
            return None
        try:
            ipaddress.ip_address(value)
        except ValueError as exc:
            raise ValueError("dest_ip must be a valid IPv4 or IPv6 address") from exc
        return value

    @model_validator(mode="after")
    def validate_kind_fields(self) -> Event:
        if self.kind is EventKind.CONNECT:
            missing = [
                name
                for name in ("dest_ip", "dest_port", "proto")
                if getattr(self, name) is None
            ]
            if missing:
                raise ValueError("connect events require " + ", ".join(missing))
        if self.kind is EventKind.OPEN:
            if not self.path:
                raise ValueError("open events require path")
            if not self.path.startswith("/"):
                raise ValueError("open event path must be absolute")
        return self

    @property
    def command_line(self) -> str:
        if self.argv:
            return " ".join(self.argv)
        return self.comm

    def group_key(self, group_by: str) -> str:
        """Grouping key used by the engine when coalescing repeated alerts."""
        container = self.container_id or "host"
        if group_by == "container":
            return container
        if group_by == "process":
            return container + ":" + str(self.pid)
        return "global"


class ProcessNode(BaseModel):
    """A single process-table entry returned by GET /api/processes."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    pid: int = Field(gt=0, le=MAX_PID)
    ppid: int = Field(ge=0, le=MAX_PID)
    comm: str = Field(min_length=1, max_length=64)
    uid: int = Field(ge=0, le=MAX_UID)
    container_id: str | None = Field(default=None, max_length=128, pattern=CONTAINER_ID_PATTERN)
    argv: list[str] = Field(default_factory=list, max_length=256)
    exe: str | None = Field(default=None, max_length=4096)
