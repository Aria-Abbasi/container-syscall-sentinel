"""Pydantic schema for the YAML detection rule pack."""

from __future__ import annotations

import fnmatch
import ipaddress
import re
from enum import StrEnum
from functools import lru_cache
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from sentinel.containers import ContainerInfo
from sentinel.events import Event, EventKind
from sentinel.paths import DEFAULT_SENSITIVE_PATTERNS, is_sensitive_path


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 0,
    Severity.MEDIUM: 1,
    Severity.HIGH: 2,
    Severity.CRITICAL: 3,
}

DEFAULT_SEVERITY_SCORE: dict[Severity, float] = {
    Severity.LOW: 25.0,
    Severity.MEDIUM: 50.0,
    Severity.HIGH: 75.0,
    Severity.CRITICAL: 95.0,
}


def severity_rank(value: Severity | str) -> int:
    severity = value if isinstance(value, Severity) else Severity(value)
    return SEVERITY_RANK[severity]


def is_external_address(value: str) -> bool:
    """True only for globally routable addresses.

    is_global excludes RFC 1918 space, loopback, link-local, multicast, shared
    CGNAT space (100.64.0.0/10), documentation ranges, and reserved blocks.
    """
    return ipaddress.ip_address(value).is_global


@lru_cache(maxsize=512)
def _compiled(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)


@lru_cache(maxsize=512)
def _network(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    return ipaddress.ip_network(value, strict=False)


class MatchSpec(BaseModel):
    """Conjunction of predicates; every populated field must match the event."""

    model_config = ConfigDict(extra="forbid")

    comm_in: list[str] = Field(default_factory=list, max_length=64)
    comm_matches: str | None = Field(default=None, max_length=200)
    argv_contains_any: list[str] = Field(default_factory=list, max_length=32)
    argv_contains_all: list[str] = Field(default_factory=list, max_length=32)
    exe_endswith: list[str] = Field(default_factory=list, max_length=32)
    container_id_glob: list[str] = Field(default_factory=list, max_length=16)
    container_name_glob: list[str] = Field(default_factory=list, max_length=16)
    container_image_glob: list[str] = Field(default_factory=list, max_length=16)
    dest_cidr: list[str] = Field(default_factory=list, max_length=32)
    dest_port_in: list[int] = Field(default_factory=list, max_length=128)
    dest_port_not_in: list[int] = Field(default_factory=list, max_length=128)
    dest_external: bool | None = None
    path_in: list[str] = Field(default_factory=list, max_length=64)
    path_glob: list[str] = Field(default_factory=list, max_length=64)
    uid_in: list[int] = Field(default_factory=list, max_length=64)
    uid_not_in: list[int] = Field(default_factory=list, max_length=64)

    @field_validator("comm_in", "exe_endswith", "argv_contains_any", "argv_contains_all")
    @classmethod
    def validate_short_strings(cls, value: list[str]) -> list[str]:
        for item in value:
            if not item or len(item) > 128:
                raise ValueError("entries must be between 1 and 128 characters")
        return value

    @field_validator("container_id_glob", "container_name_glob", "container_image_glob",
                     "path_glob", "path_in")
    @classmethod
    def validate_globs(cls, value: list[str]) -> list[str]:
        for item in value:
            if not item or len(item) > 256:
                raise ValueError("glob entries must be between 1 and 256 characters")
        return value

    @field_validator("comm_matches")
    @classmethod
    def validate_regex(cls, value: str | None) -> str | None:
        if value is None:
            return None
        try:
            re.compile(value)
        except re.error as exc:
            raise ValueError("comm_matches is not a valid regular expression") from exc
        return value

    @field_validator("dest_cidr")
    @classmethod
    def validate_cidrs(cls, value: list[str]) -> list[str]:
        for item in value:
            try:
                ipaddress.ip_network(item, strict=False)
            except ValueError as exc:
                raise ValueError("dest_cidr contains an invalid network: " + item) from exc
        return value

    @field_validator("dest_port_in", "dest_port_not_in")
    @classmethod
    def validate_ports(cls, value: list[int]) -> list[int]:
        for port in value:
            if port < 1 or port > 65535:
                raise ValueError("ports must be between 1 and 65535")
        return value

    @model_validator(mode="after")
    def require_condition(self) -> MatchSpec:
        populated = [
            value
            for value in (
                self.comm_in,
                self.comm_matches,
                self.argv_contains_any,
                self.argv_contains_all,
                self.exe_endswith,
                self.container_id_glob,
                self.container_name_glob,
                self.container_image_glob,
                self.dest_cidr,
                self.dest_port_in,
                self.dest_port_not_in,
                self.dest_external,
                self.path_in,
                self.path_glob,
                self.uid_in,
                self.uid_not_in,
            )
            if value
        ]
        if not populated:
            raise ValueError("match must define at least one condition")
        return self

    def matches(self, event: Event, container: ContainerInfo | None) -> bool:
        if self.comm_in and event.comm not in self.comm_in:
            return False
        if self.comm_matches and not _compiled(self.comm_matches).search(event.comm):
            return False
        command = event.command_line
        if self.argv_contains_any and not any(token in command for token in self.argv_contains_any):
            return False
        if self.argv_contains_all and not all(token in command for token in self.argv_contains_all):
            return False
        if self.exe_endswith:
            if not event.exe or not event.exe.endswith(tuple(self.exe_endswith)):
                return False
        if self.container_id_glob:
            if not event.container_id or not _any_glob(event.container_id, self.container_id_glob):
                return False
        if self.container_name_glob:
            if container is None or not _any_glob(container.name, self.container_name_glob):
                return False
        if self.container_image_glob:
            if container is None or not _any_glob(container.image, self.container_image_glob):
                return False
        if self.dest_cidr:
            if event.dest_ip is None:
                return False
            address = ipaddress.ip_address(event.dest_ip)
            if not any(address in _network(cidr) for cidr in self.dest_cidr):
                return False
        if self.dest_port_in and event.dest_port not in self.dest_port_in:
            return False
        if self.dest_port_not_in and event.dest_port in self.dest_port_not_in:
            return False
        if self.dest_external is not None:
            if event.dest_ip is None:
                return False
            if is_external_address(event.dest_ip) is not self.dest_external:
                return False
        if self.path_in and event.path not in self.path_in:
            return False
        if self.path_glob:
            if not event.path or not _any_glob(event.path, self.path_glob):
                return False
        if self.uid_in and event.uid not in self.uid_in:
            return False
        if self.uid_not_in and event.uid in self.uid_not_in:
            return False
        return True


def _any_glob(value: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatchcase(value, pattern) for pattern in patterns)


class Aggregation(BaseModel):
    """Alert coalescing policy that keeps a noisy rule from flooding the feed."""

    model_config = ConfigDict(extra="forbid")

    group_by: Literal["container", "process", "rule"] = "container"
    window_seconds: int = Field(default=60, ge=0, le=3600)


class Rule(BaseModel):
    """One detection rule from the YAML pack."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,63}$")
    name: str = Field(min_length=3, max_length=120)
    description: str = Field(min_length=10, max_length=500)
    kind: EventKind
    severity: Severity = Severity.MEDIUM
    score: float | None = Field(default=None, ge=0, le=100)
    enabled: bool = True
    tags: list[str] = Field(default_factory=list, max_length=12)
    match: MatchSpec
    allowlist: list[MatchSpec] = Field(default_factory=list, max_length=32)
    aggregation: Aggregation = Field(default_factory=Aggregation)

    @field_validator("tags")
    @classmethod
    def validate_tags(cls, value: list[str]) -> list[str]:
        for tag in value:
            if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", tag):
                raise ValueError("tags must be lowercase kebab-case identifiers")
        return value

    @property
    def base_score(self) -> float:
        if self.score is not None:
            return self.score
        return DEFAULT_SEVERITY_SCORE[self.severity]

    def matches(self, event: Event, container: ContainerInfo | None) -> bool:
        if event.kind is not self.kind:
            return False
        return self.match.matches(event, container)

    def is_allowlisted(self, event: Event, container: ContainerInfo | None) -> bool:
        return any(entry.matches(event, container) for entry in self.allowlist)


class ScoringConfig(BaseModel):
    """Additive risk scoring: rule base score plus contextual modifiers."""

    model_config = ConfigDict(extra="forbid")

    low_max: float = Field(default=40, gt=0, le=100)
    medium_max: float = Field(default=65, gt=0, le=100)
    high_max: float = Field(default=84, gt=0, le=100)
    root_uid_bonus: float = Field(default=10, ge=0, le=50)
    external_destination_bonus: float = Field(default=10, ge=0, le=50)
    sensitive_path_bonus: float = Field(default=5, ge=0, le=50)
    max_score: float = Field(default=100, gt=0, le=100)

    @model_validator(mode="after")
    def validate_bands(self) -> ScoringConfig:
        if not (self.low_max < self.medium_max < self.high_max <= self.max_score):
            raise ValueError(
                "scoring bands must satisfy low_max < medium_max < high_max <= max_score"
            )
        return self

    def band(self, score: float) -> Severity:
        if score < self.low_max:
            return Severity.LOW
        if score < self.medium_max:
            return Severity.MEDIUM
        if score < self.high_max:
            return Severity.HIGH
        return Severity.CRITICAL

    def apply(
        self,
        rule: Rule,
        event: Event,
        sensitive_paths: tuple[str, ...] = DEFAULT_SENSITIVE_PATTERNS,
    ) -> tuple[float, Severity, dict[str, float]]:
        breakdown: dict[str, float] = {"rule_base": rule.base_score}
        total = rule.base_score
        if event.uid == 0:
            total += self.root_uid_bonus
            breakdown["root_uid"] = self.root_uid_bonus
        if event.kind is EventKind.CONNECT and event.dest_ip and is_external_address(event.dest_ip):
            total += self.external_destination_bonus
            breakdown["external_destination"] = self.external_destination_bonus
        if event.kind is EventKind.OPEN and is_sensitive_path(event.path, sensitive_paths):
            total += self.sensitive_path_bonus
            breakdown["sensitive_path"] = self.sensitive_path_bonus
        score = min(self.max_score, max(0.0, total))
        band = self.band(score)
        severity = rule.severity if SEVERITY_RANK[rule.severity] >= SEVERITY_RANK[band] else band
        return round(score, 2), severity, breakdown


class RuleSet(BaseModel):
    """A validated rule pack: enabled rules, scoring, and aggregation policy."""

    model_config = ConfigDict(extra="forbid")

    version: Literal[1] = 1
    scoring: ScoringConfig = Field(default_factory=ScoringConfig)
    rules: list[Rule] = Field(min_length=1, max_length=500)

    @model_validator(mode="after")
    def validate_unique_ids(self) -> RuleSet:
        seen: set[str] = set()
        duplicates: list[str] = []
        for rule in self.rules:
            if rule.id in seen:
                duplicates.append(rule.id)
            seen.add(rule.id)
        if duplicates:
            raise ValueError("duplicate rule ids: " + ", ".join(sorted(set(duplicates))))
        return self

    @property
    def enabled_rules(self) -> list[Rule]:
        return [rule for rule in self.rules if rule.enabled]

    def by_id(self, rule_id: str) -> Rule | None:
        for rule in self.rules:
            if rule.id == rule_id:
                return rule
        return None

    def as_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")
