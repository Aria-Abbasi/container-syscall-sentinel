"""YAML rule pack loading with schema validation and clear error details."""

from __future__ import annotations

from importlib import resources
from pathlib import Path

import yaml
from pydantic import ValidationError

from sentinel.errors import RuleValidationError
from sentinel.rules.schema import RuleSet

DEFAULT_RULES_RESOURCE = "default_rules.yaml"


def _format_errors(exc: ValidationError) -> list[dict[str, str]]:
    formatted: list[dict[str, str]] = []
    for error in exc.errors():
        location = ".".join(str(part) for part in error.get("loc", ()))
        formatted.append({"location": location, "message": error.get("msg", "invalid value")})
    return formatted


def parse_ruleset(document: object) -> RuleSet:
    """Validate an already-parsed YAML document."""
    if not isinstance(document, dict):
        raise RuleValidationError(
            "rule pack must be a YAML mapping with version, scoring, and rules keys",
            details={"received_type": type(document).__name__},
        )
    try:
        return RuleSet.model_validate(document)
    except ValidationError as exc:
        raise RuleValidationError(
            "rule pack failed schema validation",
            details={"errors": _format_errors(exc)},
        ) from exc


def load_ruleset(path: str | Path) -> RuleSet:
    """Read and validate a rule pack from disk."""
    rules_path = Path(path)
    try:
        text = rules_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise RuleValidationError(
            "cannot read rule pack",
            details={"path": str(rules_path), "error": str(exc)},
        ) from exc
    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise RuleValidationError(
            "rule pack is not valid YAML",
            details={"path": str(rules_path), "error": str(exc)},
        ) from exc
    return parse_ruleset(document)


def load_default_ruleset() -> RuleSet:
    """Load the bundled rule pack without touching the filesystem layout."""
    resource = resources.files("sentinel.rules").joinpath(DEFAULT_RULES_RESOURCE)
    try:
        text = resource.read_text(encoding="utf-8")
    except OSError as exc:
        raise RuleValidationError(
            "bundled rule pack is missing",
            details={"resource": DEFAULT_RULES_RESOURCE, "error": str(exc)},
        ) from exc
    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise RuleValidationError(
            "bundled rule pack is not valid YAML",
            details={"resource": DEFAULT_RULES_RESOURCE, "error": str(exc)},
        ) from exc
    return parse_ruleset(document)


def load_configured_ruleset(path: str | Path | None) -> RuleSet:
    """Use the operator-supplied pack when present, otherwise the defaults."""
    if path is None:
        return load_default_ruleset()
    return load_ruleset(path)
