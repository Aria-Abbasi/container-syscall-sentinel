"""Thread-safe SQLite repository with a user_version migration runner."""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime, timedelta
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from sentinel.containers import ContainerInfo
from sentinel.errors import StorageError
from sentinel.events import Event
from sentinel.rules.engine import Alert
from sentinel.rules.schema import Rule, Severity

SCHEMA_VERSION = 1
_SEVERITIES = [severity.value for severity in Severity]


def _iso(value: datetime | None = None) -> str:
    moment = value or datetime.now(UTC)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC).isoformat(timespec="milliseconds")


def _json(value: object) -> str:
    return json.dumps(value, separators=(",", ":"), default=str)


def _loads(value: str | None, fallback: Any) -> Any:
    if not value:
        return fallback
    try:
        return json.loads(value)
    except json.JSONDecodeError:
        return fallback


_INSERT_EVENT_SQL = (
    "INSERT OR IGNORE INTO events (event_id, ts, kind, pid, ppid, uid, comm, source, "
    "container_id, cgroup, argv, exe, dest_ip, dest_port, proto, path, created_at) "
    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
)

_UPSERT_ALERT_SQL = (
    "INSERT INTO alerts (id, rule_id, rule_name, kind, severity, score, container_id, "
    "container_name, pid, comm, summary, details, event_id, count, first_seen, last_seen, tags) "
    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
    "ON CONFLICT(id) DO UPDATE SET count = excluded.count, last_seen = excluded.last_seen, "
    "score = excluded.score, severity = excluded.severity, details = excluded.details, "
    "event_id = excluded.event_id, tags = excluded.tags, summary = excluded.summary, "
    "rule_name = excluded.rule_name, container_name = excluded.container_name"
)


class Database:
    """A single-writer SQLite store guarded by a re-entrant lock.

    FastAPI runs synchronous handlers in a thread pool, so the connection is
    opened with check_same_thread=False and every statement is serialized.
    WAL mode keeps readers from blocking the background collector writer.
    """

    def __init__(
        self,
        path: str | Path = ":memory:",
        *,
        initialize: bool = True,
        busy_timeout_ms: int = 5000,
    ) -> None:
        self.path = str(path)
        self._memory = self.path == ":memory:"
        target = ":memory:" if self._memory else str(Path(self.path).expanduser())
        if not self._memory:
            Path(target).parent.mkdir(parents=True, exist_ok=True)
        try:
            self._conn = sqlite3.connect(
                target,
                check_same_thread=False,
                timeout=busy_timeout_ms / 1000,
            )
        except sqlite3.Error as exc:
            raise StorageError(
                "cannot open SQLite database",
                details={"path": self.path, "error": str(exc)},
            ) from exc
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        self._configure(busy_timeout_ms)
        if initialize:
            self.migrate()

    def _configure(self, busy_timeout_ms: int) -> None:
        with self._lock:
            try:
                self._conn.execute("PRAGMA foreign_keys = ON")
                self._conn.execute("PRAGMA busy_timeout = " + str(int(busy_timeout_ms)))
                if not self._memory:
                    self._conn.execute("PRAGMA journal_mode = WAL")
                    self._conn.execute("PRAGMA synchronous = NORMAL")
            except sqlite3.Error as exc:
                raise StorageError(
                    "failed to configure SQLite connection",
                    details={"error": str(exc)},
                ) from exc

    def migrate(self) -> int:
        """Apply the base schema exactly once and return the schema version."""
        with self._lock:
            try:
                current = int(self._conn.execute("PRAGMA user_version").fetchone()[0])
                if current > SCHEMA_VERSION:
                    raise StorageError(
                        "database schema is newer than this build",
                        details={"found": current, "supported": SCHEMA_VERSION},
                    )
                if current < SCHEMA_VERSION:
                    script = resources.files("sentinel.storage").joinpath("schema.sql").read_text(
                        encoding="utf-8"
                    )
                    self._conn.executescript(script)
                    self._conn.execute("PRAGMA user_version = " + str(SCHEMA_VERSION))
                    self._conn.commit()
                return max(current, SCHEMA_VERSION)
            except sqlite3.Error as exc:
                raise StorageError(
                    "schema migration failed",
                    details={"error": str(exc)},
                ) from exc

    def ping(self) -> bool:
        with self._lock:
            try:
                self._conn.execute("SELECT 1").fetchone()
                return True
            except sqlite3.Error:
                return False

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except sqlite3.Error:
                return

    def _query(self, sql: str, params: Sequence[Any] = ()) -> list[sqlite3.Row]:
        with self._lock:
            try:
                return list(self._conn.execute(sql, params).fetchall())
            except sqlite3.Error as exc:
                raise StorageError(
                    "query failed",
                    details={"error": str(exc)},
                ) from exc

    def _write(self, sql: str, params: Sequence[Any] = ()) -> int:
        with self._lock:
            try:
                cursor = self._conn.execute(sql, params)
                self._conn.commit()
                return cursor.rowcount
            except sqlite3.Error as exc:
                self._conn.rollback()
                raise StorageError(
                    "write failed",
                    details={"error": str(exc)},
                ) from exc

    @staticmethod
    def _event_rows(events: Iterable[Event]) -> list[tuple[Any, ...]]:
        created_at = _iso()
        return [
            (
                event.event_id,
                _iso(event.ts),
                event.kind.value,
                event.pid,
                event.ppid,
                event.uid,
                event.comm,
                event.source.value,
                event.container_id,
                event.cgroup,
                _json(event.argv),
                event.exe,
                event.dest_ip,
                event.dest_port,
                event.proto,
                event.path,
                created_at,
            )
            for event in events
        ]

    @staticmethod
    def _alert_rows(alerts: Iterable[Alert]) -> list[tuple[Any, ...]]:
        return [
            (
                alert.id,
                alert.rule_id,
                alert.rule_name,
                alert.kind,
                alert.severity,
                alert.score,
                alert.container_id,
                alert.container_name,
                alert.pid,
                alert.comm,
                alert.summary,
                _json(alert.details),
                alert.event_id,
                alert.count,
                _iso(alert.first_seen),
                _iso(alert.last_seen),
                _json(alert.tags),
            )
            for alert in alerts
        ]

    def record_ingest(self, events: Iterable[Event], alerts: Iterable[Alert]) -> int:
        """Persist a batch of events and its alerts in one transaction.

        Either both tables commit or neither does. The caller is responsible for
        claiming new event ids first (the API serializes that claim with a lock).
        """
        event_rows = self._event_rows(events)
        alert_rows = self._alert_rows(alerts)
        if not event_rows and not alert_rows:
            return 0
        with self._lock:
            try:
                before = self._conn.total_changes
                if event_rows:
                    self._conn.executemany(_INSERT_EVENT_SQL, event_rows)
                inserted = self._conn.total_changes - before
                if alert_rows:
                    self._conn.executemany(_UPSERT_ALERT_SQL, alert_rows)
                self._conn.commit()
                return inserted
            except sqlite3.Error as exc:
                self._conn.rollback()
                raise StorageError(
                    "failed to record ingest batch; events and alerts were rolled back",
                    details={"error": str(exc)},
                ) from exc

    def insert_events(self, events: Iterable[Event]) -> int:
        return self.record_ingest(events, [])

    def event_exists(self, event_id: str) -> bool:
        rows = self._query("SELECT 1 FROM events WHERE event_id = ? LIMIT 1", [event_id])
        return bool(rows)

    def list_events(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        kind: str | None = None,
        container_id: str | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        where: list[str] = []
        params: list[Any] = []
        if kind:
            where.append("kind = ?")
            params.append(kind)
        if container_id:
            where.append("container_id = ?")
            params.append(container_id)
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        total_row = self._query("SELECT COUNT(*) AS n FROM events" + clause, params)[0]
        rows = self._query(
            "SELECT * FROM events" + clause + " ORDER BY id DESC LIMIT ? OFFSET ?",
            [*params, limit, offset],
        )
        return [self._event_row(row) for row in rows], int(total_row["n"])

    def _event_row(self, row: sqlite3.Row) -> dict[str, Any]:
        record = dict(row)
        record["argv"] = _loads(record.get("argv"), [])
        return record

    def upsert_alert(self, alert: Alert) -> None:
        self.upsert_alerts([alert])

    def upsert_alerts(self, alerts: Iterable[Alert]) -> int:
        rows = self._alert_rows(alerts)
        if not rows:
            return 0
        with self._lock:
            try:
                self._conn.executemany(_UPSERT_ALERT_SQL, rows)
                self._conn.commit()
            except sqlite3.Error as exc:
                self._conn.rollback()
                raise StorageError(
                    "failed to persist alerts",
                    details={"error": str(exc)},
                ) from exc
            return len(rows)

    def _alert_row(self, row: sqlite3.Row) -> dict[str, Any]:
        record = dict(row)
        record["details"] = _loads(record.get("details"), {})
        record["tags"] = _loads(record.get("tags"), [])
        return record

    def get_alert(self, alert_id: str) -> dict[str, Any] | None:
        rows = self._query("SELECT * FROM alerts WHERE id = ?", [alert_id])
        return self._alert_row(rows[0]) if rows else None

    def list_alerts(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        severity: str | None = None,
        container_id: str | None = None,
        rule_id: str | None = None,
        min_score: float | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        where: list[str] = []
        params: list[Any] = []
        if severity:
            where.append("severity = ?")
            params.append(severity)
        if container_id:
            where.append("container_id = ?")
            params.append(container_id)
        if rule_id:
            where.append("rule_id = ?")
            params.append(rule_id)
        if min_score is not None:
            where.append("score >= ?")
            params.append(min_score)
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        total_row = self._query("SELECT COUNT(*) AS n FROM alerts" + clause, params)[0]
        rows = self._query(
            "SELECT * FROM alerts" + clause + " ORDER BY last_seen DESC, id ASC LIMIT ? OFFSET ?",
            [*params, limit, offset],
        )
        return [self._alert_row(row) for row in rows], int(total_row["n"])

    def recent_alerts(self, limit: int = 20) -> list[dict[str, Any]]:
        if limit <= 0:
            return []
        rows = self._query(
            "SELECT * FROM (SELECT * FROM alerts ORDER BY last_seen DESC, id ASC LIMIT ?) "
            "ORDER BY last_seen ASC, id ASC",
            [limit],
        )
        return [self._alert_row(row) for row in rows]

    def upsert_container(self, info: ContainerInfo, now: datetime | None = None) -> dict[str, Any]:
        timestamp = _iso(now)
        self._write(
            "INSERT INTO containers (id, name, image, labels, first_seen, last_seen) "
            "VALUES (?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET name = excluded.name, image = excluded.image, "
            "labels = excluded.labels, last_seen = excluded.last_seen",
            [info.id, info.name, info.image, _json(dict(info.labels)), timestamp, timestamp],
        )
        record = self.get_container(info.id)
        if record is None:
            raise StorageError("container upsert did not persist", details={"container_id": info.id})
        return record

    def get_container(self, container_id: str) -> dict[str, Any] | None:
        rows = self._query(
            "SELECT c.*, COUNT(a.id) AS alert_count, COALESCE(SUM(a.count), 0) AS alert_events "
            "FROM containers c LEFT JOIN alerts a ON a.container_id = c.id "
            "WHERE c.id = ? GROUP BY c.id",
            [container_id],
        )
        return self._container_row(rows[0]) if rows else None

    def _container_row(self, row: sqlite3.Row) -> dict[str, Any]:
        record = dict(row)
        record["labels"] = _loads(record.get("labels"), {})
        record["alert_count"] = int(record.get("alert_count") or 0)
        record["alert_events"] = int(record.get("alert_events") or 0)
        return record

    def list_containers(self) -> list[dict[str, Any]]:
        rows = self._query(
            "SELECT c.*, COUNT(a.id) AS alert_count, COALESCE(SUM(a.count), 0) AS alert_events "
            "FROM containers c LEFT JOIN alerts a ON a.container_id = c.id "
            "GROUP BY c.id ORDER BY c.name COLLATE NOCASE ASC, c.id ASC"
        )
        return [self._container_row(row) for row in rows]

    def upsert_rules(self, rules: Iterable[Rule]) -> int:
        timestamp = _iso()
        rows = [
            (
                rule.id,
                rule.name,
                rule.kind.value,
                rule.severity.value,
                rule.base_score,
                rule.description,
                1 if rule.enabled else 0,
                _json(rule.tags),
                yaml.safe_dump(rule.model_dump(mode="json"), sort_keys=True),
                timestamp,
            )
            for rule in rules
        ]
        if not rows:
            return 0
        with self._lock:
            try:
                self._conn.executemany(
                    "INSERT INTO rules (id, name, kind, severity, score, description, enabled, "
                    "tags, yaml, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(id) DO UPDATE SET name = excluded.name, kind = excluded.kind, "
                    "severity = excluded.severity, score = excluded.score, "
                    "description = excluded.description, tags = excluded.tags, "
                    "yaml = excluded.yaml, updated_at = excluded.updated_at",
                    rows,
                )
                self._conn.commit()
            except sqlite3.Error as exc:
                self._conn.rollback()
                raise StorageError(
                    "failed to persist rules",
                    details={"error": str(exc)},
                ) from exc
            return len(rows)

    def set_rule_enabled(self, rule_id: str, enabled: bool) -> bool:
        changed = self._write(
            "UPDATE rules SET enabled = ?, updated_at = ? WHERE id = ?",
            [1 if enabled else 0, _iso(), rule_id],
        )
        return changed > 0

    def _rule_row(self, row: sqlite3.Row) -> dict[str, Any]:
        record = dict(row)
        record["tags"] = _loads(record.get("tags"), [])
        record["enabled"] = bool(record.get("enabled"))
        return record

    def list_rules(self) -> list[dict[str, Any]]:
        rows = self._query("SELECT * FROM rules ORDER BY name COLLATE NOCASE ASC, id ASC")
        return [self._rule_row(row) for row in rows]

    def get_rule(self, rule_id: str) -> dict[str, Any] | None:
        rows = self._query("SELECT * FROM rules WHERE id = ?", [rule_id])
        return self._rule_row(rows[0]) if rows else None

    def stats(self) -> dict[str, Any]:
        with self._lock:
            total_events = int(self._query("SELECT COUNT(*) AS n FROM events")[0]["n"])
            total_alerts = int(self._query("SELECT COUNT(*) AS n FROM alerts")[0]["n"])
            total_containers = int(self._query("SELECT COUNT(*) AS n FROM containers")[0]["n"])
            severity_rows = self._query(
                "SELECT severity, COUNT(*) AS n FROM alerts GROUP BY severity"
            )
            by_severity = dict.fromkeys(_SEVERITIES, 0)
            for row in severity_rows:
                by_severity[str(row["severity"])] = int(row["n"])
            top_rule_rows = self._query(
                "SELECT rule_id, rule_name, COUNT(*) AS n FROM alerts "
                "GROUP BY rule_id, rule_name ORDER BY n DESC, rule_id ASC LIMIT 5"
            )
            container_rows = self._query(
                "SELECT container_id, COUNT(*) AS n FROM alerts WHERE container_id IS NOT NULL "
                "GROUP BY container_id ORDER BY n DESC, container_id ASC LIMIT 5"
            )
            since = _iso(datetime.now(UTC) - timedelta(hours=1))
            events_last_hour = int(
                self._query("SELECT COUNT(*) AS n FROM events WHERE ts >= ?", [since])[0]["n"]
            )
        return {
            "total_events": total_events,
            "total_alerts": total_alerts,
            "total_containers": total_containers,
            "by_severity": by_severity,
            "top_rules": [
                {
                    "rule_id": str(row["rule_id"]),
                    "rule_name": str(row["rule_name"]),
                    "count": int(row["n"]),
                }
                for row in top_rule_rows
            ],
            "top_containers": [
                {"container_id": str(row["container_id"]), "count": int(row["n"])}
                for row in container_rows
            ],
            "events_last_hour": events_last_hour,
        }
