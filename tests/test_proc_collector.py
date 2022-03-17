"""Integration tests for the unprivileged /proc polling collector."""

from __future__ import annotations

from datetime import timedelta

import pytest
from sentinel.collector.proc_fallback import ProcCollector
from sentinel.errors import CollectorUnavailable
from sentinel.events import EventKind

from tests.support import (
    CONTAINER_HEX,
    FIXED_TS,
    add_process,
    hex_endpoint,
    remove_process,
    write_net_tcp,
)


def make_collector(root, *, emit_initial: bool = True) -> ProcCollector:
    return ProcCollector(proc_root=root, emit_initial=emit_initial, clock=lambda: FIXED_TS)


def test_initial_poll_emits_exec_events(proc_root) -> None:
    collector = make_collector(proc_root)
    collector.start()
    events = collector.collect()
    execs = [event for event in events if event.kind is EventKind.EXEC]
    assert {event.pid for event in execs} == {100, 101}
    nginx = next(event for event in execs if event.pid == 100)
    assert nginx.comm == "nginx"
    assert nginx.ppid == 1
    assert nginx.uid == 101
    assert nginx.argv == ["nginx", "-g", "daemon off;"]
    assert nginx.exe == "/usr/sbin/nginx"
    assert nginx.container_id == CONTAINER_HEX
    assert nginx.cgroup is not None and CONTAINER_HEX in nginx.cgroup


def test_initial_poll_omits_exec_without_emit_initial(proc_root) -> None:
    collector = make_collector(proc_root, emit_initial=False)
    events = collector.collect()
    assert all(event.kind is not EventKind.EXEC for event in events)
    assert {event.kind for event in events} == {EventKind.CONNECT, EventKind.OPEN}


def test_polls_do_not_repeat_exec_events(proc_root) -> None:
    collector = make_collector(proc_root)
    collector.collect()
    assert collector.collect() == []


def test_new_and_removed_processes_emit_exec_and_exit(proc_root) -> None:
    collector = make_collector(proc_root)
    collector.collect()
    remove_process(proc_root, 101)
    add_process(proc_root, 200, "curl", ppid=100, uid=101, argv=["curl", "http://example.test"])
    events = collector.collect()
    kinds = {(event.kind, event.pid) for event in events}
    assert (EventKind.EXEC, 200) in kinds
    assert (EventKind.EXIT, 101) in kinds


def test_connect_events_decode_destinations_and_dedupe(proc_root) -> None:
    collector = make_collector(proc_root, emit_initial=False)
    first = collector.collect()
    connects = [event for event in first if event.kind is EventKind.CONNECT]
    assert {(event.dest_ip, event.dest_port) for event in connects} == {
        ("10.0.0.5", 443),
        ("8.8.8.8", 4444),
    }
    assert all(event.proto == "tcp" for event in connects)
    assert all(event.container_id == CONTAINER_HEX for event in connects)
    assert collector.collect() == []


def test_listen_sockets_do_not_emit_connect(proc_root) -> None:
    collector = make_collector(proc_root, emit_initial=False)
    events = collector.collect()
    assert all(event.dest_port != 8080 for event in events if event.kind is EventKind.CONNECT)


def test_open_events_only_for_sensitive_paths_and_once(proc_root) -> None:
    collector = make_collector(proc_root, emit_initial=False)
    events = collector.collect()
    opens = [event for event in events if event.kind is EventKind.OPEN]
    assert [(event.pid, event.path) for event in opens] == [(101, "/etc/shadow")]
    assert collector.collect() == []


def test_new_sensitive_fd_emits_open_event(proc_root) -> None:
    collector = make_collector(proc_root, emit_initial=False)
    collector.collect()
    (proc_root / "100" / "fd" / "9").symlink_to("/var/run/docker.sock")
    events = collector.collect()
    opens = [event for event in events if event.kind is EventKind.OPEN]
    assert [(event.pid, event.path) for event in opens] == [(100, "/var/run/docker.sock")]


def test_socket_without_connection_row_is_ignored(proc_root) -> None:
    write_net_tcp(proc_root, [])
    collector = make_collector(proc_root, emit_initial=False)
    events = collector.collect()
    assert all(event.kind is not EventKind.CONNECT for event in events)
    assert all(event.kind is not EventKind.EXEC for event in events)


def test_unreadable_process_is_skipped(proc_root) -> None:
    add_process(proc_root, 300, "broken")
    (proc_root / "300" / "stat").unlink()
    collector = make_collector(proc_root)
    events = collector.collect()
    assert {event.pid for event in events if event.kind is EventKind.EXEC} == {100, 101}
    assert collector.scan_errors == 1


def test_snapshot_uses_last_poll_and_reports_tree(proc_root) -> None:
    collector = make_collector(proc_root)
    collector.collect()
    nodes = {node.pid: node for node in collector.snapshot()}
    assert nodes[100].ppid == 1
    assert nodes[101].ppid == 100
    assert nodes[101].container_id == CONTAINER_HEX
    assert nodes[101].argv == ["bash", "-i"]


def test_tcp6_socket_is_decoded(tmp_path) -> None:
    add_process(
        tmp_path,
        50,
        "grpc",
        uid=0,
        cgroup="/system.slice/docker-" + CONTAINER_HEX + ".scope",
        fds={3: "socket:[8888]"},
    )
    write_net_tcp(
        tmp_path,
        [(hex_endpoint("::1", 41000, "tcp6"), hex_endpoint("2001:db8::9", 8443, "tcp6"), "01", 0, 8888)],
        family="tcp6",
    )
    collector = make_collector(tmp_path, emit_initial=False)
    connects = [event for event in collector.collect() if event.kind is EventKind.CONNECT]
    assert len(connects) == 1
    assert connects[0].dest_ip == "2001:db8::9"
    assert connects[0].dest_port == 8443


def test_timestamps_come_from_the_injected_clock(proc_root) -> None:
    collector = ProcCollector(proc_root=proc_root, emit_initial=True, clock=lambda: FIXED_TS + timedelta(seconds=5))
    events = collector.collect()
    assert all(event.ts == FIXED_TS + timedelta(seconds=5) for event in events)


def test_start_requires_readable_proc_root(tmp_path) -> None:
    collector = ProcCollector(proc_root=tmp_path / "missing")
    with pytest.raises(CollectorUnavailable):
        collector.start()
