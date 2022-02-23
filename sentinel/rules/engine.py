"""Stateful streaming rule engine with allowlists, scoring, and coalescing."""

from __future__ import annotations

import copy
import threading
import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sentinel.containers import ContainerInfo, ContainerRegistry
from sentinel.events import Event, EventKind, utc_now
from sentinel.paths import DEFAULT_SENSITIVE_PATTERNS
from sentinel.rules.schema import Rule, RuleSet

MAX_AGGREGATES = 10_000


def _iso(value: datetime) -> str:
    return value.isoformat(timespec="milliseconds")


@dataclass
class Alert:
    """A fired rule instance, possibly coalesced across several events."""

    id: str
    rule_id: str
    rule_name: str
    kind: str
    severity: str
    score: float
    container_id: str | None
    container_name: str | None
    pid: int
    comm: str
    summary: str
    details: dict[str, Any]
    event_id: str
    count: int
    first_seen: datetime
    last_seen: datetime
    tags: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "kind": self.kind,
            "severity": self.severity,
            "score": self.score,
            "container_id": self.container_id,
            "container_name": self.container_name,
            "pid": self.pid,
            "comm": self.comm,
            "summary": self.summary,
            "details": self.details,
            "event_id": self.event_id,
            "count": self.count,
            "first_seen": _iso(self.first_seen),
            "last_seen": _iso(self.last_seen),
            "tags": list(self.tags),
        }


@dataclass
class EngineStats:
    events_seen: int = 0
    rules_evaluated: int = 0
    matches: int = 0
    allowlisted: int = 0
    alerts_created: int = 0
    alerts_aggregated: int = 0
    by_rule: dict[str, int] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "events_seen": self.events_seen,
            "rules_evaluated": self.rules_evaluated,
            "matches": self.matches,
            "allowlisted": self.allowlisted,
            "alerts_created": self.alerts_created,
            "alerts_aggregated": self.alerts_aggregated,
            "by_rule": dict(self.by_rule),
        }


class RuleEngine:
    """Evaluate normalized events against a validated rule pack.

    The engine is thread-safe: the background monitor and the HTTP ingest
    endpoint can evaluate events concurrently without corrupting aggregates.
    """

    def __init__(
        self,
        ruleset: RuleSet,
        containers: ContainerRegistry | None = None,
        sensitive_paths: tuple[str, ...] = DEFAULT_SENSITIVE_PATTERNS,
        clock=utc_now,
    ) -> None:
        self._ruleset = ruleset
        self._containers = containers or ContainerRegistry()
        self._sensitive_paths = sensitive_paths
        self._clock = clock
        self._aggregates: dict[str, Alert] = {}
        self._stats = EngineStats()
        self._lock = threading.RLock()

    @property
    def ruleset(self) -> RuleSet:
        return self._ruleset

    @property
    def containers(self) -> ContainerRegistry:
        return self._containers

    @property
    def stats(self) -> EngineStats:
        return self._stats

    def get_rule(self, rule_id: str) -> Rule | None:
        return self._ruleset.by_id(rule_id)

    def set_enabled(self, rule_id: str, enabled: bool) -> Rule | None:
        with self._lock:
            rule = self._ruleset.by_id(rule_id)
            if rule is None:
                return None
            rule.enabled = enabled
            return rule

    def reset(self) -> None:
        with self._lock:
            self._aggregates.clear()
            self._stats = EngineStats()

    def snapshot_state(self) -> tuple[dict[str, Alert], EngineStats]:
        """Copy aggregates and counters so a failed DB commit can be undone."""
        with self._lock:
            return copy.deepcopy(self._aggregates), copy.deepcopy(self._stats)

    def restore_state(self, snapshot: tuple[dict[str, Alert], EngineStats]) -> None:
        with self._lock:
            self._aggregates = copy.deepcopy(snapshot[0])
            self._stats = copy.deepcopy(snapshot[1])

    def evaluate(self, events: Iterable[Event]) -> list[Alert]:
        results: list[Alert] = []
        batch = list(events)
        with self._lock:
            if batch:
                self._prune(max(event.ts for event in batch))
            for event in batch:
                self._stats.events_seen += 1
                container = self._containers.resolve(event.container_id)
                for rule in self._ruleset.rules:
                    if not rule.enabled or event.kind is not rule.kind:
                        continue
                    self._stats.rules_evaluated += 1
                    if not rule.match.matches(event, container):
                        continue
                    if rule.is_allowlisted(event, container):
                        self._stats.allowlisted += 1
                        continue
                    self._stats.matches += 1
                    results.append(self._fire(rule, event, container))
        return results

    def _fire(self, rule: Rule, event: Event, container: ContainerInfo | None) -> Alert:
        score, severity, breakdown = self._ruleset.scoring.apply(
            rule, event, self._sensitive_paths
        )
        key = rule.id + "|" + event.group_key(rule.aggregation.group_by)
        existing = self._aggregates.get(key)
        window = rule.aggregation.window_seconds
        if (
            existing is not None
            and window > 0
            and (event.ts - existing.first_seen).total_seconds() <= window
        ):
            existing.count += 1
            existing.last_seen = max(existing.last_seen, event.ts)
            existing.event_id = event.event_id
            existing.summary = self._summary(event, container)
            existing.details = self._details(rule, event, breakdown, key)
            if score > existing.score:
                existing.score = score
                existing.severity = severity.value
            self._stats.alerts_aggregated += 1
            return existing

        alert = Alert(
            id=uuid.uuid4().hex,
            rule_id=rule.id,
            rule_name=rule.name,
            kind=event.kind.value,
            severity=severity.value,
            score=score,
            container_id=event.container_id,
            container_name=container.name if container else None,
            pid=event.pid,
            comm=event.comm,
            summary=self._summary(event, container),
            details=self._details(rule, event, breakdown, key),
            event_id=event.event_id,
            count=1,
            first_seen=event.ts,
            last_seen=event.ts,
            tags=list(rule.tags),
        )
        self._aggregates[key] = alert
        self._stats.alerts_created += 1
        self._stats.by_rule[rule.id] = self._stats.by_rule.get(rule.id, 0) + 1
        return alert

    def _summary(self, event: Event, container: ContainerInfo | None) -> str:
        where = ""
        if container is not None:
            where = " in " + container.name
        elif event.container_id:
            where = " in container " + event.container_id[:12]
        if event.kind is EventKind.EXEC:
            command = event.command_line
            if len(command) > 120:
                command = command[:117] + "..."
            return event.comm + " executed" + where + ": " + command
        if event.kind is EventKind.CONNECT:
            target = str(event.dest_ip) + ":" + str(event.dest_port)
            return event.comm + " connected to " + target + "/" + str(event.proto) + where
        if event.kind is EventKind.OPEN:
            return event.comm + " opened " + str(event.path) + where
        return event.comm + " exited" + where

    def _details(
        self,
        rule: Rule,
        event: Event,
        breakdown: dict[str, float],
        group_key: str,
    ) -> dict[str, Any]:
        return {
            "rule_description": rule.description,
            "score_breakdown": breakdown,
            "aggregate_key": group_key,
            "source": event.source.value,
            "event": {
                "kind": event.kind.value,
                "pid": event.pid,
                "ppid": event.ppid,
                "uid": event.uid,
                "comm": event.comm,
                "argv": list(event.argv[:16]),
                "dest_ip": event.dest_ip,
                "dest_port": event.dest_port,
                "proto": event.proto,
                "path": event.path,
                "container_id": event.container_id,
                "cgroup": event.cgroup,
            },
        }

    def _prune(self, now: datetime) -> None:
        windows = [rule.aggregation.window_seconds for rule in self._ruleset.rules]
        horizon = timedelta(seconds=(max(windows) if windows else 60) * 2)
        cutoff = now - horizon
        stale = [key for key, alert in self._aggregates.items() if alert.last_seen < cutoff]
        for key in stale:
            del self._aggregates[key]
        if len(self._aggregates) > MAX_AGGREGATES:
            ordered = sorted(self._aggregates.items(), key=lambda item: item[1].last_seen)
            overflow = len(self._aggregates) - MAX_AGGREGATES
            for key, _ in ordered[:overflow]:
                del self._aggregates[key]
