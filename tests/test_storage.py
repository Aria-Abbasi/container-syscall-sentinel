"""Persistence tests: migrations, pagination, filters, and concurrency."""

from __future__ import annotations

import sqlite3
import threading
from datetime import timedelta

import pytest
from sentinel.containers import ContainerInfo, ContainerRegistry
from sentinel.errors import StorageError
from sentinel.events import Event, EventKind
from sentinel.rules.engine import RuleEngine
from sentinel.rules.loader import load_default_ruleset
from sentinel.storage.db import SCHEMA_VERSION, Database

from tests.support import (
    CONTAINER_HEX,
    FIXED_TS,
    OTHER_CONTAINER_HEX,
    connect_event,
    exec_event,
    open_event,
)


@pytest.fixture
def db(tmp_path):
    database = Database(tmp_path / "sentinel.db")
    yield database
    database.close()


@pytest.fixture
def engine() -> RuleEngine:
    return RuleEngine(
        load_default_ruleset(),
        ContainerRegistry(
            [ContainerInfo(id=CONTAINER_HEX, name="web-frontend", image="nginx:1.25")]
        ),
    )


def record(db: Database, engine: RuleEngine, events: list[Event]):
    alerts = engine.evaluate(events)
    db.insert_events(events)
    db.upsert_alerts(alerts)
    return alerts


def make_event(index: int, kind: EventKind = EventKind.EXEC) -> Event:
    if kind is EventKind.OPEN:
        return open_event(event_id=f"evt-{index:04d}", pid=100 + index, path="/etc/shadow")
    if kind is EventKind.CONNECT:
        return connect_event(
            event_id=f"evt-{index:04d}", pid=100 + index, dest_ip="8.8.8.8", dest_port=4444
        )
    return exec_event(event_id=f"evt-{index:04d}", pid=100 + index, comm="sleep")


def test_migration_creates_schema_and_version(tmp_path) -> None:
    path = tmp_path / "sentinel.db"
    database = Database(path)
    try:
        assert database.migrate() == SCHEMA_VERSION
        with sqlite3.connect(path) as connection:
            tables = {
                row[0]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                )
            }
            version = connection.execute("PRAGMA user_version").fetchone()[0]
        assert {"events", "alerts", "containers", "rules"} <= tables
        assert version == SCHEMA_VERSION
    finally:
        database.close()


def test_newer_schema_is_rejected(tmp_path) -> None:
    path = tmp_path / "sentinel.db"
    database = Database(path)
    database.close()
    with sqlite3.connect(path) as connection:
        connection.execute("PRAGMA user_version = 99")
        connection.commit()
    with pytest.raises(StorageError) as excinfo:
        Database(path)
    assert excinfo.value.details["found"] == 99


def test_event_insert_is_idempotent_by_event_id(db: Database) -> None:
    event = make_event(1)
    assert db.insert_events([event]) == 1
    assert db.insert_events([event]) == 0
    assert db.event_exists(event.event_id)
    assert not db.event_exists("missing-event")
    items, total = db.list_events()
    assert total == 1
    assert items[0]["argv"] == []
    assert items[0]["ts"].startswith("2022-02-16T12:00:00")


def test_event_pagination_and_filters(db: Database) -> None:
    events = [make_event(index) for index in range(5)]
    events.append(make_event(6, EventKind.OPEN))
    db.insert_events(events)
    page, total = db.list_events(limit=2, offset=1)
    assert total == 6
    assert len(page) == 2
    opens, open_total = db.list_events(kind="open")
    assert open_total == 1
    assert opens[0]["kind"] == "open"
    filtered, filtered_total = db.list_events(kind="exec", container_id=OTHER_CONTAINER_HEX)
    assert filtered_total == 0


def test_alert_round_trip_and_upsert_counts(db: Database, engine: RuleEngine) -> None:
    alerts = record(db, engine, [open_event(pid=104, path="/var/run/docker.sock")])
    alert = alerts[0]
    stored = db.get_alert(alert.id)
    assert stored is not None
    assert stored["rule_id"] == "container-runtime-socket-access"
    assert stored["details"]["score_breakdown"]["rule_base"] == 96
    assert stored["tags"] == ["container-escape", "mitre-t1611"]
    alert.count = 4
    db.upsert_alert(alert)
    refreshed = db.get_alert(alert.id)
    assert refreshed is not None
    assert refreshed["count"] == 4
    assert db.get_alert("missing") is None


def test_record_ingest_persists_events_and_alerts_together(db: Database, engine: RuleEngine) -> None:
    event = open_event(event_id="atomic-event-0002", path="/etc/shadow")
    alert = engine.evaluate([event])[0]
    assert db.record_ingest([event], [alert]) == 1
    assert db.event_exists(event.event_id)
    stored = db.get_alert(alert.id)
    assert stored is not None
    assert stored["rule_id"] == "sensitive-credential-read"


def test_record_ingest_rolls_back_both_tables_on_alert_failure(db: Database, engine: RuleEngine) -> None:
    event = open_event(event_id="atomic-event-0001", path="/etc/shadow")
    alert = engine.evaluate([event])[0]
    alert.severity = "bogus"
    with pytest.raises(StorageError):
        db.record_ingest([event], [alert])
    assert db.event_exists(event.event_id) is False
    assert db.list_events()[1] == 0
    assert db.list_alerts()[1] == 0


def test_alert_upsert_refreshes_summary_and_names(db: Database, engine: RuleEngine) -> None:
    alert = engine.evaluate(
        [open_event(event_id="coalesce-0001", path="/var/run/docker.sock")]
    )[0]
    db.upsert_alert(alert)
    alert.summary = "cat opened /run/docker.sock"
    alert.container_name = "renamed-container"
    alert.rule_name = "Renamed rule"
    db.upsert_alert(alert)
    stored = db.get_alert(alert.id)
    assert stored is not None
    assert stored["summary"] == "cat opened /run/docker.sock"
    assert stored["container_name"] == "renamed-container"
    assert stored["rule_name"] == "Renamed rule"


def test_alert_filters_and_min_score(db: Database, engine: RuleEngine) -> None:
    events = [
        exec_event(container_id=CONTAINER_HEX, comm="bash", pid=100),
        exec_event(container_id=OTHER_CONTAINER_HEX, comm="apt-get", pid=101),
        connect_event(container_id=OTHER_CONTAINER_HEX, pid=102, dest_ip="8.8.8.8", dest_port=4444),
        open_event(container_id=OTHER_CONTAINER_HEX, pid=103, path="/etc/shadow"),
    ]
    record(db, engine, events)
    critical, critical_total = db.list_alerts(severity="critical")
    assert critical_total == 1
    assert critical[0]["severity"] == "critical"
    rule_items, rule_total = db.list_alerts(rule_id="package-manager-at-runtime")
    assert rule_total == 1
    assert rule_items[0]["comm"] == "apt-get"
    scored, scored_total = db.list_alerts(min_score=80)
    assert scored_total == 1
    container_items, container_total = db.list_alerts(container_id=CONTAINER_HEX)
    assert container_total == 1
    assert container_items[0]["container_id"] == CONTAINER_HEX


def test_alert_pagination_orders_by_last_seen(db: Database, engine: RuleEngine) -> None:
    for index, offset in enumerate((0, 60, 120)):
        event = open_event(
            event_id=f"page-{index:04d}",
            pid=200 + index,
            path="/etc/shadow",
            ts=FIXED_TS + timedelta(seconds=offset),
        )
        engine.reset()
        db.upsert_alert(engine.evaluate([event])[0])
    items, total = db.list_alerts(limit=2)
    assert total == 3
    assert len(items) == 2
    assert items[0]["last_seen"] > items[1]["last_seen"]
    assert items[0]["last_seen"].startswith("2022-02-16T12:02:00")


def test_recent_alerts_limited_chronologically(db: Database, engine: RuleEngine) -> None:
    for index, offset in enumerate((0, 30, 60)):
        event = open_event(
            event_id=f"recent-{index}",
            pid=300 + index,
            path="/etc/shadow",
            ts=FIXED_TS + timedelta(seconds=offset),
        )
        engine.reset()
        db.upsert_alert(engine.evaluate([event])[0])
    recent = db.recent_alerts(limit=2)
    assert len(recent) == 2
    assert recent[0]["last_seen"] < recent[1]["last_seen"]
    assert recent == sorted(recent, key=lambda item: item["last_seen"])


def test_container_upsert_preserves_first_seen_and_counts(db: Database, engine: RuleEngine) -> None:
    info = ContainerInfo(id=CONTAINER_HEX, name="web-frontend", image="nginx:1.25", labels={"tier": "web"})
    created = db.upsert_container(info, now=FIXED_TS)
    assert created["alert_count"] == 0
    updated = db.upsert_container(
        ContainerInfo(id=CONTAINER_HEX, name="web-frontend-v2", image="nginx:1.27"),
        now=FIXED_TS + timedelta(hours=1),
    )
    assert updated["name"] == "web-frontend-v2"
    assert updated["first_seen"] == created["first_seen"]
    assert updated["labels"] == {}
    record(
        db,
        engine,
        [exec_event(container_id=CONTAINER_HEX, comm="bash", pid=100)],
    )
    containers = db.list_containers()
    assert len(containers) == 1
    assert containers[0]["alert_count"] == 1
    assert containers[0]["alert_events"] == 1
    assert db.get_container("missing") is None


def test_rule_persistence_preserves_toggle(db: Database, ruleset) -> None:
    assert db.upsert_rules(ruleset.rules) == 5
    assert db.set_rule_enabled("interactive-shell-in-web", False)
    assert not db.set_rule_enabled("does-not-exist", True)
    db.upsert_rules(ruleset.rules)
    stored = db.get_rule("interactive-shell-in-web")
    assert stored is not None
    assert stored["enabled"] is False
    assert stored["yaml"]
    assert db.get_rule("missing") is None


def test_filters_are_parameterized_against_injection(db: Database, engine: RuleEngine) -> None:
    record(db, engine, [open_event(pid=500, path="/etc/shadow")])
    injected, total = db.list_alerts(severity="critical' OR '1'='1")
    assert (injected, total) == ([], 0)
    injected, total = db.list_alerts(container_id="x' OR '1'='1")
    assert (injected, total) == ([], 0)
    _, clean_total = db.list_alerts()
    assert clean_total == 1


def test_concurrent_inserts_are_serialized(db: Database) -> None:
    errors: list[BaseException] = []

    def worker(worker_id: int) -> None:
        try:
            for index in range(25):
                event = make_event(worker_id * 100 + index)
                event = event.model_copy(update={"event_id": f"worker-{worker_id}-{index}"})
                db.insert_events([event])
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(worker_id,)) for worker_id in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []
    _, total = db.list_events(limit=1)
    assert total == 100


def test_stats_include_zero_severities_and_top_rules(db: Database, engine: RuleEngine) -> None:
    empty = db.stats()
    assert empty["by_severity"] == {"low": 0, "medium": 0, "high": 0, "critical": 0}
    assert empty["total_events"] == 0
    record(
        db,
        engine,
        [
            open_event(container_id=OTHER_CONTAINER_HEX, pid=103, path="/etc/shadow"),
            exec_event(container_id=OTHER_CONTAINER_HEX, comm="apt-get", pid=101),
        ],
    )
    stats = db.stats()
    assert stats["total_events"] == 2
    assert stats["total_alerts"] == 2
    assert stats["by_severity"]["critical"] == 1
    assert stats["by_severity"]["medium"] == 1
    assert stats["top_rules"][0]["count"] == 1
