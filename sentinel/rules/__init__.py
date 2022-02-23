"""YAML detection rules: schema, loader, and the streaming rule engine."""

from __future__ import annotations

from sentinel.rules.engine import Alert, EngineStats, RuleEngine
from sentinel.rules.loader import load_default_ruleset, load_ruleset
from sentinel.rules.schema import (
    SEVERITY_RANK,
    Aggregation,
    MatchSpec,
    Rule,
    RuleSet,
    ScoringConfig,
    Severity,
)

__all__ = [
    "SEVERITY_RANK",
    "Aggregation",
    "Alert",
    "EngineStats",
    "MatchSpec",
    "Rule",
    "RuleEngine",
    "RuleSet",
    "ScoringConfig",
    "Severity",
    "load_default_ruleset",
    "load_ruleset",
]
