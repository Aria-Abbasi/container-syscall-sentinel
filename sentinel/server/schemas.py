"""Request and response models for the HTTP API."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from sentinel.containers import CONTAINER_ID_PATTERN
from sentinel.events import Event


class ErrorDetail(BaseModel):
    code: str
    message: str
    details: dict[str, Any] | None = None
    request_id: str | None = None


class ErrorOut(BaseModel):
    error: ErrorDetail


class HealthOut(BaseModel):
    status: str
    version: str
    collector: str
    database_ok: bool
    uptime_seconds: float
    monitor: dict[str, Any]


class VersionOut(BaseModel):
    name: str
    version: str
    api_version: str


class AlertOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    rule_id: str
    rule_name: str
    kind: str
    severity: str
    score: float
    container_id: str | None = None
    container_name: str | None = None
    pid: int
    comm: str
    summary: str
    details: dict[str, Any]
    event_id: str
    count: int
    first_seen: str
    last_seen: str
    tags: list[str]


class AlertPage(BaseModel):
    items: list[AlertOut]
    total: int
    limit: int
    offset: int


class EventOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str
    ts: str
    kind: str
    pid: int
    ppid: int
    uid: int
    comm: str
    source: str
    container_id: str | None = None
    cgroup: str | None = None
    argv: list[str]
    exe: str | None = None
    dest_ip: str | None = None
    dest_port: int | None = None
    proto: str | None = None
    path: str | None = None
    created_at: str


class EventPage(BaseModel):
    items: list[EventOut]
    total: int
    limit: int
    offset: int


class IngestResponse(BaseModel):
    accepted: int
    alerts: list[AlertOut]


class BatchIn(BaseModel):
    events: list[Event] = Field(min_length=1, max_length=10000)


class RuleOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    description: str
    kind: str
    severity: str
    score: float
    enabled: bool
    tags: list[str]
    match: dict[str, Any]
    allowlist: list[dict[str, Any]]
    aggregation: dict[str, Any]


class RuleListOut(BaseModel):
    version: int
    scoring: dict[str, Any]
    rules: list[RuleOut]


class RuleUpdate(BaseModel):
    enabled: bool


class ContainerIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=128, pattern=CONTAINER_ID_PATTERN)
    name: str = Field(min_length=1, max_length=128)
    image: str = Field(default="", max_length=256)
    labels: dict[str, str] = Field(default_factory=dict)

    @field_validator("labels")
    @classmethod
    def validate_labels(cls, value: dict[str, str]) -> dict[str, str]:
        if len(value) > 32:
            raise ValueError("at most 32 labels are allowed")
        for key, item in value.items():
            if not key or len(key) > 64 or len(item) > 256:
                raise ValueError("label keys must be 1-64 chars and values at most 256 chars")
        return value


class ContainerOut(BaseModel):
    id: str
    name: str
    image: str
    labels: dict[str, str]
    alert_count: int
    alert_events: int
    first_seen: str | None = None
    last_seen: str | None = None


class ProcessNodeOut(BaseModel):
    pid: int
    ppid: int
    comm: str
    uid: int
    container_id: str | None = None
    argv: list[str]
    exe: str | None = None


class ProcessResponse(BaseModel):
    generated_at: str
    count: int
    nodes: list[ProcessNodeOut]


class TopRule(BaseModel):
    rule_id: str
    rule_name: str
    count: int


class TopContainer(BaseModel):
    container_id: str
    count: int


class StatsOut(BaseModel):
    total_events: int
    total_alerts: int
    total_containers: int
    by_severity: dict[str, int]
    top_rules: list[TopRule]
    top_containers: list[TopContainer]
    events_last_hour: int
    engine: dict[str, Any]
    monitor: dict[str, Any]
