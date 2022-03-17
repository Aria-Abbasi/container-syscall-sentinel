"""CLI tests for rules validation, /proc collection, and database tooling."""

from __future__ import annotations

import json
from pathlib import Path

import sentinel
from sentinel.cli import app as cli_app
from typer.testing import CliRunner

from tests.support import add_process, build_proc_fixture

RUNNER = CliRunner()


def parse_last_json(output: str) -> dict:
    lines = [line for line in output.splitlines() if line.strip().startswith("{")]
    assert lines, output
    return json.loads(lines[-1])


def test_version_command() -> None:
    result = RUNNER.invoke(cli_app, ["version"])
    assert result.exit_code == 0
    payload = parse_last_json(result.output)
    assert payload["version"] == sentinel.__version__


def test_rules_validate_bundled_pack() -> None:
    pack = Path(sentinel.__file__).resolve().parent / "rules" / "default_rules.yaml"
    result = RUNNER.invoke(cli_app, ["rules", "validate", "--file", str(pack)])
    assert result.exit_code == 0, result.output
    payload = parse_last_json(result.output)
    assert payload["ok"] is True
    assert payload["version"] == 1
    assert len(payload["rules"]) == 5


def test_rules_validate_rejects_bad_pack(tmp_path) -> None:
    pack = tmp_path / "bad.yaml"
    pack.write_text("version: 1\nrules: []\n", encoding="utf-8")
    result = RUNNER.invoke(cli_app, ["rules", "validate", "--file", str(pack)])
    assert result.exit_code == 2
    payload = parse_last_json(result.output)
    assert payload["ok"] is False
    assert payload["error"]["code"] == "rule_validation_error"


def test_db_init_and_stats(tmp_path) -> None:
    database = tmp_path / "cli.db"
    initialized = RUNNER.invoke(cli_app, ["db", "init", "--path", str(database)])
    assert initialized.exit_code == 0, initialized.output
    assert database.is_file()
    payload = parse_last_json(initialized.output)
    assert payload["schema_version"] == 1

    stats = RUNNER.invoke(cli_app, ["db", "stats", "--path", str(database)])
    assert stats.exit_code == 0, stats.output
    payload = parse_last_json(stats.output)
    assert payload["total_events"] == 0
    assert payload["by_severity"]["critical"] == 0


def test_collect_once_from_fake_proc(tmp_path) -> None:
    root = tmp_path / "proc"
    root.mkdir()
    build_proc_fixture(root)
    result = RUNNER.invoke(cli_app, ["collect", "--proc-root", str(root), "--once"])
    assert result.exit_code == 0, result.output
    events = [json.loads(line) for line in result.output.splitlines() if line.startswith("{")]
    assert len(events) >= 4
    assert {event["kind"] for event in events} >= {"exec", "connect", "open"}
    connects = [event for event in events if event["kind"] == "connect"]
    assert {event["dest_ip"] for event in connects} == {"10.0.0.5", "8.8.8.8"}


def test_collect_reports_unreadable_proc_root(tmp_path) -> None:
    result = RUNNER.invoke(
        cli_app, ["collect", "--proc-root", str(tmp_path / "missing"), "--once"]
    )
    assert result.exit_code == 2
    payload = parse_last_json(result.output)
    assert payload["ok"] is False
    assert payload["error"]["code"] == "collector_unavailable"


def test_collect_limit_stops_after_n_events(tmp_path) -> None:
    root = tmp_path / "proc"
    root.mkdir()
    add_process(root, 900, "solo", argv=["solo"], fds={3: "/etc/shadow"})
    result = RUNNER.invoke(
        cli_app, ["collect", "--proc-root", str(root), "--once", "--limit", "1"]
    )
    assert result.exit_code == 0, result.output
    events = [json.loads(line) for line in result.output.splitlines() if line.startswith("{")]
    assert len(events) == 1
