"""Validation tests for the YAML rule schema and loader."""

from __future__ import annotations

import copy

import pytest
import yaml
from sentinel.errors import RuleValidationError
from sentinel.rules.loader import load_default_ruleset, load_ruleset, parse_ruleset
from sentinel.rules.schema import SEVERITY_RANK, RuleSet, Severity


def default_document() -> dict:
    return load_default_ruleset().model_dump(mode="json")


def test_default_pack_is_valid_and_unique() -> None:
    ruleset = load_default_ruleset()
    assert ruleset.version == 1
    ids = [rule.id for rule in ruleset.rules]
    assert len(ids) == len(set(ids)) == 5
    assert all(rule.enabled for rule in ruleset.rules)
    assert ruleset.enabled_rules == ruleset.rules


def test_duplicate_rule_ids_are_rejected() -> None:
    document = default_document()
    document["rules"].append(copy.deepcopy(document["rules"][0]))
    with pytest.raises(RuleValidationError) as excinfo:
        parse_ruleset(document)
    messages = [item["message"] for item in excinfo.value.details["errors"]]
    assert any("duplicate rule ids" in message for message in messages)


def test_unknown_rule_field_is_rejected() -> None:
    document = default_document()
    document["rules"][0]["unexpected_field"] = True
    with pytest.raises(RuleValidationError) as excinfo:
        parse_ruleset(document)
    locations = [item["location"] for item in excinfo.value.details["errors"]]
    assert any("unexpected_field" in location for location in locations)


def test_match_requires_at_least_one_condition() -> None:
    document = default_document()
    document["rules"][0]["match"] = {}
    with pytest.raises(RuleValidationError):
        parse_ruleset(document)


def test_invalid_regex_is_rejected() -> None:
    document = default_document()
    document["rules"][0]["match"] = {"comm_matches": "([unclosed"}
    with pytest.raises(RuleValidationError):
        parse_ruleset(document)


def test_invalid_cidr_is_rejected() -> None:
    document = default_document()
    document["rules"][0]["match"] = {"dest_cidr": ["10.0.0.0/99"]}
    with pytest.raises(RuleValidationError):
        parse_ruleset(document)


def test_invalid_port_is_rejected() -> None:
    document = default_document()
    document["rules"][0]["match"] = {"dest_port_in": [70000]}
    with pytest.raises(RuleValidationError):
        parse_ruleset(document)


def test_scoring_bands_must_increase() -> None:
    document = default_document()
    document["scoring"]["low_max"] = 90
    document["scoring"]["medium_max"] = 60
    with pytest.raises(RuleValidationError):
        parse_ruleset(document)


def test_version_must_be_one() -> None:
    document = default_document()
    document["version"] = 2
    with pytest.raises(RuleValidationError):
        parse_ruleset(document)


def test_score_out_of_range_is_rejected() -> None:
    document = default_document()
    document["rules"][0]["score"] = 250
    with pytest.raises(RuleValidationError):
        parse_ruleset(document)


def test_rule_id_must_be_kebab_case() -> None:
    document = default_document()
    document["rules"][0]["id"] = "Not Valid"
    with pytest.raises(RuleValidationError):
        parse_ruleset(document)


def test_empty_allowlist_entry_is_rejected() -> None:
    document = default_document()
    document["rules"][0]["allowlist"] = [{}]
    with pytest.raises(RuleValidationError):
        parse_ruleset(document)


def test_document_must_be_a_mapping() -> None:
    with pytest.raises(RuleValidationError) as excinfo:
        parse_ruleset(["not", "a", "mapping"])
    assert excinfo.value.details["received_type"] == "list"


def test_load_ruleset_from_file(tmp_path) -> None:
    path = tmp_path / "rules.yaml"
    path.write_text(yaml.safe_dump(default_document()), encoding="utf-8")
    ruleset = load_ruleset(path)
    assert isinstance(ruleset, RuleSet)
    assert len(ruleset.rules) == 5


def test_load_ruleset_missing_file() -> None:
    with pytest.raises(RuleValidationError) as excinfo:
        load_ruleset("/nonexistent/rules.yaml")
    assert "cannot read rule pack" in excinfo.value.message


def test_load_ruleset_invalid_yaml(tmp_path) -> None:
    path = tmp_path / "broken.yaml"
    path.write_text("rules: [unclosed\n", encoding="utf-8")
    with pytest.raises(RuleValidationError) as excinfo:
        load_ruleset(path)
    assert "not valid YAML" in excinfo.value.message


def test_severity_ranking_is_stable() -> None:
    assert SEVERITY_RANK[Severity.CRITICAL] > SEVERITY_RANK[Severity.HIGH]
    assert SEVERITY_RANK[Severity.HIGH] > SEVERITY_RANK[Severity.MEDIUM]
    assert SEVERITY_RANK[Severity.MEDIUM] > SEVERITY_RANK[Severity.LOW]
