"""HTTP API tests: validation, persistence, filters, auth, and errors."""

from __future__ import annotations

import asyncio

import httpx
from sentinel.collector.proc_fallback import ProcCollector
from sentinel.errors import StorageError

from tests.support import CONTAINER_HEX, OTHER_CONTAINER_HEX


def exec_body(event_id: str, **overrides) -> dict:
    payload = {
        "event_id": event_id,
        "kind": "exec",
        "pid": 101,
        "ppid": 1,
        "uid": 1000,
        "comm": "bash",
        "argv": ["bash", "-i"],
        "container_id": CONTAINER_HEX,
    }
    payload.update(overrides)
    return payload


def open_body(event_id: str, path: str, **overrides) -> dict:
    payload = {
        "event_id": event_id,
        "kind": "open",
        "pid": 44,
        "ppid": 1,
        "uid": 0,
        "comm": "cat",
        "path": path,
        "container_id": OTHER_CONTAINER_HEX,
    }
    payload.update(overrides)
    return payload


def connect_body(event_id: str, **overrides) -> dict:
    payload = {
        "event_id": event_id,
        "kind": "connect",
        "pid": 45,
        "ppid": 1,
        "uid": 1000,
        "comm": "curl",
        "dest_ip": "8.8.8.8",
        "dest_port": 4444,
        "proto": "tcp",
        "container_id": OTHER_CONTAINER_HEX,
    }
    payload.update(overrides)
    return payload


async def register_container(client, **overrides) -> dict:
    payload = {"id": CONTAINER_HEX, "name": "web-frontend", "image": "nginx:1.25"}
    payload.update(overrides)
    response = await client.post("/api/containers", json=payload)
    assert response.status_code == 201
    return response.json()


async def test_health_and_version(client) -> None:
    health = await client.get("/api/health")
    assert health.status_code == 200
    body = health.json()
    assert body["status"] == "ok"
    assert body["database_ok"] is True
    assert body["collector"] == "proc"
    assert body["monitor"]["running"] is False

    version = await client.get("/api/version")
    assert version.status_code == 200
    assert version.json()["name"] == "container-syscall-sentinel"
    assert version.json()["version"] == "1.0.0"


async def test_ingest_runs_rules_and_persists(client) -> None:
    await register_container(client)
    response = await client.post("/api/events", json=exec_body("api-event-0001"))
    assert response.status_code == 201
    body = response.json()
    assert body["accepted"] == 1
    assert len(body["alerts"]) == 1
    alert = body["alerts"][0]
    assert alert["rule_id"] == "interactive-shell-in-web"
    assert alert["container_name"] == "web-frontend"

    alerts = await client.get("/api/alerts")
    assert alerts.status_code == 200
    assert alerts.json()["total"] == 1
    assert alerts.json()["items"][0]["id"] == alert["id"]

    detail = await client.get("/api/alerts/" + alert["id"])
    assert detail.status_code == 200
    assert detail.json()["summary"].startswith("bash executed in web-frontend")

    events = await client.get("/api/events")
    assert events.json()["total"] == 1
    assert events.json()["items"][0]["argv"] == ["bash", "-i"]


async def test_replayed_event_is_idempotent(client) -> None:
    await register_container(client)
    first = await client.post("/api/events", json=exec_body("api-event-0002"))
    second = await client.post("/api/events", json=exec_body("api-event-0002"))
    assert first.json()["accepted"] == 1
    assert second.json()["accepted"] == 0
    assert second.json()["alerts"] == []
    alerts = await client.get("/api/alerts")
    assert alerts.json()["total"] == 1
    events = await client.get("/api/events")
    assert events.json()["total"] == 1


async def test_validation_errors_are_structured(client) -> None:
    response = await client.post(
        "/api/events",
        json={"kind": "connect", "pid": 1, "ppid": 0, "uid": 0, "comm": "x"},
        headers={"x-request-id": "client-request-1"},
    )
    assert response.status_code == 422
    body = response.json()
    assert body["error"]["code"] == "validation_error"
    assert body["error"]["request_id"] == "client-request-1"
    assert body["error"]["details"]["errors"]
    assert response.headers["x-request-id"] == "client-request-1"

    relative = await client.post("/api/events", json=open_body("api-event-0003", "relative/path"))
    assert relative.status_code == 422

    bad_ip = await client.post(
        "/api/events", json=connect_body("api-event-0004", dest_ip="999.999.999.999")
    )
    assert bad_ip.status_code == 422


async def test_batch_ingest_respects_limit(build_client) -> None:
    events = [exec_body(f"batch-event-{index:04d}") for index in range(3)]
    async with build_client({"max_batch_events": 2}) as client:
        too_many = await client.post("/api/events/batch", json={"events": events})
        assert too_many.status_code == 422
        assert too_many.json()["error"]["code"] == "invalid_request"
        assert too_many.json()["error"]["details"]["maximum"] == 2

        ok = await client.post("/api/events/batch", json={"events": events[:2]})
        assert ok.status_code == 201
        assert ok.json()["accepted"] == 2

        empty = await client.post("/api/events/batch", json={"events": []})
        assert empty.status_code == 422


async def test_alert_filters_and_pagination(client) -> None:
    await register_container(client)
    await register_container(client, id=OTHER_CONTAINER_HEX, name="worker", image="python:3.12")
    await client.post("/api/events", json=exec_body("filter-0001"))
    await client.post("/api/events", json=open_body("filter-0002", "/etc/shadow"))
    await client.post(
        "/api/events", json=open_body("filter-0003", "/var/run/docker.sock", container_id=None, pid=46)
    )
    await client.post("/api/events", json=connect_body("filter-0004"))

    everything = await client.get("/api/alerts")
    assert everything.json()["total"] == 4

    critical = await client.get("/api/alerts", params={"severity": "critical"})
    assert critical.json()["total"] == 2

    high = await client.get("/api/alerts", params={"severity": "high"})
    assert high.json()["total"] == 2

    minimum = await client.get("/api/alerts", params={"min_score": 90})
    assert minimum.json()["total"] == 2

    container = await client.get("/api/alerts", params={"container_id": OTHER_CONTAINER_HEX})
    assert container.json()["total"] == 2

    rule = await client.get("/api/alerts", params={"rule_id": "sensitive-credential-read"})
    assert rule.json()["total"] == 1

    page = await client.get("/api/alerts", params={"limit": 1, "offset": 1})
    assert page.status_code == 200
    assert page.json()["total"] == 4
    assert len(page.json()["items"]) == 1

    invalid = await client.get("/api/alerts", params={"severity": "severe"})
    assert invalid.status_code == 422


async def test_unknown_resources_return_structured_404(client) -> None:
    missing = await client.get("/api/alerts/does-not-exist")
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "not_found"

    missing_rule = await client.patch("/api/rules/nope", json={"enabled": False})
    assert missing_rule.status_code == 404

    unknown = await client.get("/api/does-not-exist")
    assert unknown.status_code == 404
    assert unknown.json()["error"]["code"] == "not_found"


async def test_rule_list_and_toggle(client) -> None:
    response = await client.get("/api/rules")
    assert response.status_code == 200
    body = response.json()
    assert body["version"] == 1
    assert len(body["rules"]) == 5
    assert body["scoring"]["root_uid_bonus"] == 10
    rule = next(item for item in body["rules"] if item["id"] == "interactive-shell-in-web")
    assert rule["enabled"] is True
    assert rule["match"]["comm_in"]

    toggled = await client.patch(
        "/api/rules/interactive-shell-in-web", json={"enabled": False}
    )
    assert toggled.status_code == 200
    assert toggled.json()["enabled"] is False
    refreshed = await client.get("/api/rules")
    stored = next(
        item for item in refreshed.json()["rules"] if item["id"] == "interactive-shell-in-web"
    )
    assert stored["enabled"] is False
    assert (await client.get("/api/stats")).json()["engine"]["rules_evaluated"] == 0


async def test_container_registration_and_validation(client) -> None:
    created = await register_container(client, labels={"tier": "web"})
    assert created["id"] == CONTAINER_HEX
    assert created["alert_count"] == 0
    listings = await client.get("/api/containers")
    assert len(listings.json()) == 1
    assert listings.json()[0]["labels"] == {"tier": "web"}

    invalid = await client.post(
        "/api/containers", json={"id": "bad id", "name": "invalid", "image": ""}
    )
    assert invalid.status_code == 422

    updated = await client.post(
        "/api/containers",
        json={"id": CONTAINER_HEX, "name": "web-frontend-v2", "image": "nginx:1.27"},
    )
    assert updated.status_code == 201
    assert updated.json()["name"] == "web-frontend-v2"


async def test_stats_reflect_engine_and_store(client) -> None:
    await register_container(client)
    await client.post("/api/events", json=exec_body("stats-0001"))
    await client.post("/api/events", json=open_body("stats-0002", "/etc/shadow"))
    stats = await client.get("/api/stats")
    assert stats.status_code == 200
    body = stats.json()
    assert body["total_events"] == 2
    assert body["total_alerts"] == 2
    assert body["by_severity"]["critical"] == 1
    assert body["by_severity"]["high"] == 1
    assert body["total_containers"] == 1
    assert body["engine"]["events_seen"] == 2
    assert body["monitor"]["polls"] == 0


async def test_processes_endpoint_uses_real_proc_parser(build_client, proc_root) -> None:
    collector = ProcCollector(proc_root=proc_root, emit_initial=True)
    async with build_client({"proc_root": proc_root}, collector=collector) as client:
        response = await client.get("/api/processes")
        assert response.status_code == 200
        body = response.json()
        assert body["count"] == 2
        nodes = {node["pid"]: node for node in body["nodes"]}
        assert nodes[100]["comm"] == "nginx"
        assert nodes[101]["ppid"] == 100
        assert nodes[101]["container_id"] == CONTAINER_HEX
        assert nodes[101]["argv"] == ["bash", "-i"]
        assert body["generated_at"].endswith("+00:00")


async def test_bearer_token_is_enforced_when_configured(build_client) -> None:
    async with build_client({"api_token": "supersecret-token"}) as client:
        public_health = await client.get("/api/health")
        assert public_health.status_code == 200

        unauthorized = await client.get("/api/alerts")
        assert unauthorized.status_code == 401
        assert unauthorized.json()["error"]["code"] == "unauthorized"
        assert unauthorized.headers["www-authenticate"] == "Bearer"

        wrong = await client.get(
            "/api/alerts", headers={"Authorization": "Bearer wrong-token-value"}
        )
        assert wrong.status_code == 401

        authorized = await client.get(
            "/api/alerts", headers={"Authorization": "Bearer supersecret-token"}
        )
        assert authorized.status_code == 200

        query_token = await client.get("/api/alerts", params={"token": "supersecret-token"})
        assert query_token.status_code == 401
        assert query_token.json()["error"]["code"] == "unauthorized"


async def test_token_never_appears_in_structured_logs(build_client, capsys) -> None:
    async with build_client({"api_token": "supersecret-token"}) as client:
        authorized = await client.get(
            "/api/alerts", headers={"Authorization": "Bearer supersecret-token"}
        )
        assert authorized.status_code == 200
        rejected = await client.get("/api/alerts", params={"token": "supersecret-token"})
        assert rejected.status_code == 401
    captured = capsys.readouterr()
    sentinel_lines = [
        line
        for line in captured.out.splitlines()
        if line.startswith("{") and '"logger": "sentinel.' in line
    ]
    assert sentinel_lines
    for line in sentinel_lines:
        assert "supersecret-token" not in line


async def test_concurrent_duplicate_ingest_is_idempotent(client) -> None:
    await register_container(client)
    body = exec_body("race-event-0001")
    responses = await asyncio.gather(
        *[client.post("/api/events", json=body) for _ in range(16)]
    )
    assert [response.status_code for response in responses] == [201] * 16
    assert sum(response.json()["accepted"] for response in responses) == 1
    alerts = await client.get("/api/alerts")
    assert alerts.json()["total"] == 1
    assert alerts.json()["items"][0]["count"] == 1


async def test_ingest_rolls_back_when_persistence_fails(build_app, monkeypatch) -> None:
    application = build_app()
    original = application.state.db.record_ingest
    attempts = {"count": 0}

    def flaky_record(events, alerts):
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise StorageError("simulated commit failure")
        return original(events, alerts)

    monkeypatch.setattr(application.state.db, "record_ingest", flaky_record)
    transport = httpx.ASGITransport(app=application)
    async with httpx.AsyncClient(transport=transport, base_url="http://sentinel.test") as client:
        registered = await client.post(
            "/api/containers",
            json={"id": CONTAINER_HEX, "name": "web-frontend", "image": "nginx:1.25"},
        )
        assert registered.status_code == 201
        first = await client.post("/api/events", json=exec_body("atomic-event-0001"))
        assert first.status_code == 500
        assert first.json()["error"]["code"] == "storage_error"
        assert (await client.get("/api/events")).json()["total"] == 0
        assert (await client.get("/api/alerts")).json()["total"] == 0

        retry = await client.post("/api/events", json=exec_body("atomic-event-0001"))
        assert retry.status_code == 201
        assert retry.json()["accepted"] == 1
        assert (await client.get("/api/events")).json()["total"] == 1
        stored = (await client.get("/api/alerts")).json()
        assert stored["total"] == 1
        assert stored["items"][0]["count"] == 1
        engine_stats = (await client.get("/api/stats")).json()["engine"]
        assert engine_stats["events_seen"] == 1
        assert engine_stats["matches"] == 1
        assert engine_stats["alerts_created"] == 1


async def test_cors_preflight_allows_configured_origin(client) -> None:
    response = await client.options(
        "/api/alerts",
        headers={
            "Origin": "http://127.0.0.1:5173",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://127.0.0.1:5173"


async def test_event_pagination_and_filters(client) -> None:
    for index in range(3):
        await client.post(
            "/api/events",
            json=exec_body(f"page-event-{index:04d}", pid=200 + index, container_id=None),
        )
    await client.post("/api/events", json=open_body("page-event-open", "/etc/shadow"))
    page = await client.get("/api/events", params={"limit": 2, "offset": 0})
    assert page.json()["total"] == 4
    assert len(page.json()["items"]) == 2
    opens = await client.get("/api/events", params={"kind": "open"})
    assert opens.json()["total"] == 1
    assert opens.json()["items"][0]["path"] == "/etc/shadow"
