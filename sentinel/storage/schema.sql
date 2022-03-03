-- Schema for container-syscall-sentinel. Applied once, tracked by PRAGMA user_version.

CREATE TABLE IF NOT EXISTS events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id     TEXT    NOT NULL UNIQUE,
    ts           TEXT    NOT NULL,
    kind         TEXT    NOT NULL CHECK (kind IN ('exec', 'connect', 'open', 'exit')),
    pid          INTEGER NOT NULL,
    ppid         INTEGER NOT NULL,
    uid          INTEGER NOT NULL,
    comm         TEXT    NOT NULL,
    source       TEXT    NOT NULL CHECK (source IN ('ebpf', 'proc')),
    container_id TEXT,
    cgroup       TEXT,
    argv         TEXT    NOT NULL DEFAULT '[]',
    exe          TEXT,
    dest_ip      TEXT,
    dest_port    INTEGER,
    proto        TEXT,
    path         TEXT,
    created_at   TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_ts ON events (ts);
CREATE INDEX IF NOT EXISTS idx_events_kind ON events (kind);
CREATE INDEX IF NOT EXISTS idx_events_container ON events (container_id);

CREATE TABLE IF NOT EXISTS alerts (
    id             TEXT    PRIMARY KEY,
    rule_id        TEXT    NOT NULL,
    rule_name      TEXT    NOT NULL,
    kind           TEXT    NOT NULL,
    severity       TEXT    NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    score          REAL    NOT NULL,
    container_id   TEXT,
    container_name TEXT,
    pid            INTEGER NOT NULL,
    comm           TEXT    NOT NULL,
    summary        TEXT    NOT NULL,
    details        TEXT    NOT NULL DEFAULT '{}',
    event_id       TEXT    NOT NULL,
    count          INTEGER NOT NULL DEFAULT 1,
    first_seen     TEXT    NOT NULL,
    last_seen      TEXT    NOT NULL,
    tags           TEXT    NOT NULL DEFAULT '[]'
);

CREATE INDEX IF NOT EXISTS idx_alerts_last_seen ON alerts (last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts (severity);
CREATE INDEX IF NOT EXISTS idx_alerts_rule ON alerts (rule_id);
CREATE INDEX IF NOT EXISTS idx_alerts_container ON alerts (container_id);

CREATE TABLE IF NOT EXISTS containers (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    image      TEXT NOT NULL DEFAULT '',
    labels     TEXT NOT NULL DEFAULT '{}',
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_containers_name ON containers (name);

CREATE TABLE IF NOT EXISTS rules (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    kind        TEXT NOT NULL,
    severity    TEXT NOT NULL,
    score       REAL NOT NULL,
    description TEXT NOT NULL,
    enabled     INTEGER NOT NULL DEFAULT 1,
    tags        TEXT NOT NULL DEFAULT '[]',
    yaml        TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
