"""Command line interface: serve, collect, validate rules, and inspect storage."""

from __future__ import annotations

import json
import time
from pathlib import Path

import typer

from sentinel import __version__
from sentinel.collector.proc_fallback import ProcCollector
from sentinel.config import Settings
from sentinel.errors import CollectorUnavailable, RuleValidationError
from sentinel.rules.loader import load_ruleset
from sentinel.storage.db import Database

app = typer.Typer(
    help="Container Syscall Sentinel: runtime anomaly detection for containers.",
    no_args_is_help=True,
    add_completion=False,
)
rules_app = typer.Typer(help="Inspect and validate YAML rule packs.", no_args_is_help=True)
db_app = typer.Typer(help="Initialize and inspect the SQLite store.", no_args_is_help=True)
app.add_typer(rules_app, name="rules")
app.add_typer(db_app, name="db")


def _echo_json(payload: object) -> None:
    typer.echo(json.dumps(payload, default=str, separators=(",", ":")))


@app.command()
def serve(
    host: str = typer.Option("", "--host", help="Bind address (defaults to SENTINEL_HOST)."),
    port: int = typer.Option(0, "--port", help="Bind port (defaults to SENTINEL_PORT)."),
    reload: bool = typer.Option(False, "--reload", help="Reload on source changes (development)."),
) -> None:
    """Run the API and the embedded collector with uvicorn."""
    import uvicorn

    settings = Settings.from_env()
    bind_host = host or settings.host
    bind_port = port or settings.port
    typer.echo("starting sentinel on " + bind_host + ":" + str(bind_port))
    uvicorn.run(
        "sentinel.server.main:create_app",
        factory=True,
        host=bind_host,
        port=bind_port,
        reload=reload,
        log_level=settings.log_level.lower(),
        access_log=False,
    )


@app.command()
def collect(
    proc_root: str = typer.Option("", "--proc-root", help="procfs root (defaults to SENTINEL_PROC_ROOT)."),
    once: bool = typer.Option(True, "--once/--watch", help="Emit one poll or poll continuously."),
    poll_interval: float = typer.Option(0.0, "--poll-interval", help="Seconds between polls."),
    emit_initial: bool = typer.Option(True, "--emit-initial/--no-emit-initial", help="Emit exec events for the initial process table."),
    limit: int = typer.Option(0, "--limit", help="Stop after this many events (0 means unlimited)."),
) -> None:
    """Poll /proc and print normalized events as JSON lines."""
    settings = Settings.from_env()
    root = Path(proc_root) if proc_root else settings.proc_root
    interval = poll_interval or settings.poll_interval
    collector = ProcCollector(
        proc_root=root,
        poll_interval=interval,
        emit_initial=emit_initial,
        sensitive_paths=settings.sensitive_paths,
    )
    try:
        collector.start()
    except CollectorUnavailable as exc:
        _echo_json({"ok": False, "error": exc.to_payload()})
        raise typer.Exit(code=2) from exc
    emitted = 0
    try:
        while True:
            for event in collector.collect():
                _echo_json(event.model_dump(mode="json"))
                emitted += 1
                if limit and emitted >= limit:
                    raise typer.Exit(code=0)
            if once:
                raise typer.Exit(code=0)
            time.sleep(interval)
    except KeyboardInterrupt:
        typer.echo("collector stopped", err=True)
        raise typer.Exit(code=0) from None
    finally:
        collector.stop()


@rules_app.command("validate")
def rules_validate(
    file: str = typer.Option(..., "--file", "-f", help="Path to the YAML rule pack."),
) -> None:
    """Validate a rule pack and print its rule identifiers."""
    try:
        ruleset = load_ruleset(file)
    except RuleValidationError as exc:
        _echo_json({"ok": False, "error": exc.to_payload()})
        raise typer.Exit(code=2) from exc
    _echo_json(
        {
            "ok": True,
            "version": ruleset.version,
            "rules": [rule.id for rule in ruleset.rules],
            "enabled": len(ruleset.enabled_rules),
        }
    )


@db_app.command("init")
def db_init(
    path: str = typer.Option("", "--path", help="SQLite path (defaults to SENTINEL_DB_PATH)."),
) -> None:
    """Create the database and apply the schema migration."""
    settings = Settings.from_env()
    target = path or str(settings.db_path)
    database = Database(target)
    try:
        version = database.migrate()
    finally:
        database.close()
    _echo_json({"ok": True, "database": target, "schema_version": version})


@db_app.command("stats")
def db_stats(
    path: str = typer.Option("", "--path", help="SQLite path (defaults to SENTINEL_DB_PATH)."),
) -> None:
    """Print alert and event totals from an existing database."""
    settings = Settings.from_env()
    target = path or str(settings.db_path)
    database = Database(target)
    try:
        payload = database.stats()
    finally:
        database.close()
    _echo_json({"ok": True, "database": target, **payload})


@app.command()
def version() -> None:
    """Print the package version."""
    _echo_json({"name": "container-syscall-sentinel", "version": __version__})
