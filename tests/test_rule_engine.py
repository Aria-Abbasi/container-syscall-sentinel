"""Behavioral tests for the YAML-driven detection engine."""

from __future__ import annotations

from datetime import timedelta

import pytest
from sentinel.containers import ContainerInfo, ContainerRegistry
from sentinel.events import EventKind
from sentinel.rules.engine import RuleEngine
from sentinel.rules.schema import SEVERITY_RANK, Severity

from tests.support import (
    CONTAINER_HEX,
    OTHER_CONTAINER_HEX,
    connect_event,
    exec_event,
    open_event,
)


def seeded_events() -> list:
    return [
        exec_event(container_id=CONTAINER_HEX, comm="bash", pid=100),
        exec_event(container_id=OTHER_CONTAINER_HEX, comm="apt-get", pid=101),
        connect_event(container_id=OTHER_CONTAINER_HEX, pid=102, dest_ip="8.8.8.8", dest_port=4444),
        open_event(container_id=OTHER_CONTAINER_HEX, pid=103, path="/etc/shadow"),
        open_event(container_id=OTHER_CONTAINER_HEX, pid=104, path="/var/run/docker.sock"),
    ]


def test_each_seeded_rule_fires_exactly_once(engine: RuleEngine) -> None:
    alerts = engine.evaluate(seeded_events())
    assert [alert.rule_id for alert in alerts] == [
        "interactive-shell-in-web",
        "package-manager-at-runtime",
        "unexpected-outbound-connection",
        "sensitive-credential-read",
        "container-runtime-socket-access",
    ]
    assert all(alert.count == 1 for alert in alerts)
    assert engine.stats.alerts_created == 5
    assert engine.stats.matches == 5


def test_allowlisted_container_name_does_not_fire(ruleset) -> None:
    registry = ContainerRegistry(
        [ContainerInfo(id=CONTAINER_HEX, name="web-debug", image="nginx:1.25")]
    )
    engine = RuleEngine(ruleset, registry)
    alerts = engine.evaluate(
        [exec_event(container_id=CONTAINER_HEX, comm="bash", pid=100)]
    )
    assert alerts == []
    assert engine.stats.allowlisted == 1


def test_allowlisted_process_does_not_fire(engine: RuleEngine) -> None:
    alerts = engine.evaluate(
        [open_event(container_id=OTHER_CONTAINER_HEX, comm="sshd", path="/etc/shadow")]
    )
    assert alerts == []
    assert engine.stats.allowlisted == 1


def test_private_destination_does_not_fire(engine: RuleEngine) -> None:
    alerts = engine.evaluate(
        [connect_event(container_id=OTHER_CONTAINER_HEX, dest_ip="10.0.0.9", dest_port=4444)]
    )
    assert alerts == []


def test_cgnat_destination_is_not_external(engine: RuleEngine) -> None:
    alerts = engine.evaluate(
        [connect_event(container_id=OTHER_CONTAINER_HEX, dest_ip="100.64.0.1", dest_port=4444)]
    )
    assert alerts == []
    assert engine.stats.allowlisted == 0


def test_public_registry_cidr_allowlist_suppresses_alert(engine: RuleEngine) -> None:
    alerts = engine.evaluate(
        [
            connect_event(
                container_id=OTHER_CONTAINER_HEX,
                dest_ip="140.82.112.10",
                dest_port=4444,
            )
        ]
    )
    assert alerts == []
    assert engine.stats.allowlisted == 1


def test_proxy_container_allowlist_suppresses_alert(ruleset) -> None:
    registry = ContainerRegistry(
        [ContainerInfo(id=OTHER_CONTAINER_HEX, name="egress-proxy", image="envoy:1.31")]
    )
    engine = RuleEngine(ruleset, registry)
    alerts = engine.evaluate(
        [
            connect_event(
                container_id=OTHER_CONTAINER_HEX,
                dest_ip="8.8.4.4",
                dest_port=4444,
            )
        ]
    )
    assert alerts == []
    assert engine.stats.allowlisted == 1


def test_common_port_is_excluded(engine: RuleEngine) -> None:
    alerts = engine.evaluate(
        [connect_event(container_id=OTHER_CONTAINER_HEX, dest_ip="8.8.8.8", dest_port=443)]
    )
    assert alerts == []


def test_severity_and_score_mapping(engine: RuleEngine) -> None:
    alerts = {alert.rule_id: alert for alert in engine.evaluate(seeded_events())}
    expected = {
        "interactive-shell-in-web": (Severity.HIGH, 72.0),
        "package-manager-at-runtime": (Severity.MEDIUM, 55.0),
        "unexpected-outbound-connection": (Severity.HIGH, 78.0),
        "sensitive-credential-read": (Severity.CRITICAL, 93.0),
        "container-runtime-socket-access": (Severity.CRITICAL, 100.0),
    }
    for rule_id, (severity, score) in expected.items():
        alert = alerts[rule_id]
        assert alert.severity == severity.value
        assert alert.score == score
    ordered = sorted(alerts.values(), key=lambda alert: alert.score, reverse=True)
    assert [SEVERITY_RANK[Severity(alert.severity)] for alert in ordered] == sorted(
        [SEVERITY_RANK[Severity(alert.severity)] for alert in ordered], reverse=True
    )


def test_root_uid_bonus_and_clamping(ruleset) -> None:
    engine = RuleEngine(ruleset)
    alerts = engine.evaluate(
        [
            open_event(
                container_id=CONTAINER_HEX,
                uid=0,
                comm="cat",
                path="/etc/shadow",
            )
        ]
    )
    alert = alerts[0]
    assert alert.score == 100.0
    assert alert.severity == "critical"
    breakdown = alert.details["score_breakdown"]
    assert breakdown["rule_base"] == 88
    assert breakdown["root_uid"] == 10
    assert breakdown["sensitive_path"] == 5


def test_aggregation_coalesces_same_container(engine: RuleEngine) -> None:
    first = open_event(container_id=OTHER_CONTAINER_HEX, pid=104, path="/var/run/docker.sock")
    second = open_event(
        container_id=OTHER_CONTAINER_HEX,
        pid=104,
        path="/var/run/docker.sock",
        ts=first.ts + timedelta(seconds=10),
    )
    alerts = engine.evaluate([first])
    alerts += engine.evaluate([second])
    assert len(alerts) == 2
    assert alerts[0].id == alerts[1].id
    assert alerts[1].count == 2
    assert alerts[1].last_seen == second.ts
    assert engine.stats.alerts_created == 1
    assert engine.stats.alerts_aggregated == 1


def test_coalesced_alert_tracks_latest_event(engine: RuleEngine) -> None:
    first = open_event(container_id=OTHER_CONTAINER_HEX, pid=104, path="/var/run/docker.sock")
    second = open_event(
        container_id=OTHER_CONTAINER_HEX,
        pid=104,
        path="/run/docker.sock",
        ts=first.ts + timedelta(seconds=5),
    )
    initial = engine.evaluate([first])[0]
    updated = engine.evaluate([second])[0]
    assert initial.id == updated.id
    assert updated.count == 2
    assert "/run/docker.sock" in updated.summary
    assert updated.details["event"]["path"] == "/run/docker.sock"


def test_aggregation_window_expiry_creates_new_alert(engine: RuleEngine) -> None:
    first = open_event(container_id=OTHER_CONTAINER_HEX, pid=104, path="/var/run/docker.sock")
    second = open_event(
        container_id=OTHER_CONTAINER_HEX,
        pid=104,
        path="/var/run/docker.sock",
        ts=first.ts + timedelta(seconds=301),
    )
    first_alert = engine.evaluate([first])[0]
    second_alert = engine.evaluate([second])[0]
    assert first_alert.id != second_alert.id
    assert second_alert.count == 1


def test_process_grouping_splits_alerts(engine: RuleEngine) -> None:
    first = open_event(container_id=OTHER_CONTAINER_HEX, pid=104, path="/var/run/docker.sock")
    second = open_event(
        container_id=OTHER_CONTAINER_HEX,
        pid=105,
        path="/var/run/docker.sock",
        ts=first.ts + timedelta(seconds=5),
    )
    alerts = engine.evaluate([first, second])
    assert len(alerts) == 2
    assert {alert.pid for alert in alerts} == {104, 105}
    assert all(alert.count == 1 for alert in alerts)


def test_disabled_rule_does_not_fire(engine: RuleEngine) -> None:
    assert engine.set_enabled("interactive-shell-in-web", False) is not None
    assert engine.evaluate([exec_event(container_id=CONTAINER_HEX, comm="bash")]) == []
    assert engine.set_enabled("interactive-shell-in-web", True) is not None
    assert len(engine.evaluate([exec_event(container_id=CONTAINER_HEX, comm="bash")])) == 1


def test_unknown_rule_toggle_returns_none(engine: RuleEngine) -> None:
    assert engine.set_enabled("does-not-exist", False) is None
    assert engine.get_rule("does-not-exist") is None


def test_unmatched_event_types_are_ignored(engine: RuleEngine) -> None:
    assert engine.evaluate([exec_event(container_id=CONTAINER_HEX, comm="sleep")]) == []
    assert engine.stats.events_seen == 1
    assert engine.stats.matches == 0


def test_stats_track_allowlist_and_rules(engine: RuleEngine) -> None:
    engine.evaluate(
        [
            exec_event(container_id=CONTAINER_HEX, comm="bash"),
            open_event(container_id=OTHER_CONTAINER_HEX, comm="sshd", path="/etc/shadow"),
        ]
    )
    stats = engine.stats.as_dict()
    assert stats["events_seen"] == 2
    assert stats["by_rule"]["interactive-shell-in-web"] == 1
    assert stats["allowlisted"] == 1


def test_reset_clears_aggregates(engine: RuleEngine) -> None:
    first = engine.evaluate([seeded_events()[0]])[0]
    engine.reset()
    assert engine.stats.as_dict()["events_seen"] == 0
    second = engine.evaluate([seeded_events()[0]])[0]
    assert first.id != second.id


@pytest.mark.parametrize(
    ("group_by", "expected"),
    [("container", 1), ("process", 2), ("rule", 1)],
)
def test_group_key_shapes(engine: RuleEngine, group_by: str, expected: int) -> None:
    from tests.support import FIXED_TS

    rule = engine.get_rule("container-runtime-socket-access")
    assert rule is not None
    rule.aggregation.group_by = group_by
    rule.aggregation.window_seconds = 300
    first = open_event(container_id=OTHER_CONTAINER_HEX, pid=104, path="/var/run/docker.sock")
    second = open_event(
        container_id=OTHER_CONTAINER_HEX,
        pid=105,
        path="/var/run/docker.sock",
        ts=FIXED_TS + timedelta(seconds=5),
    )
    alerts = engine.evaluate([first, second])
    assert len({alert.id for alert in alerts}) == expected
    assert max(alert.count for alert in alerts) == (2 if expected == 1 else 1)
    assert all(alert.kind == EventKind.OPEN.value for alert in alerts)
