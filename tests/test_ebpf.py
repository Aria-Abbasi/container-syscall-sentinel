"""Tests for the optional bcc eBPF collector and its clean unavailability path."""

from __future__ import annotations

import os
import socket
from datetime import UTC, datetime

import pytest
from sentinel.collector import ebpf_tracer
from sentinel.collector.ebpf_tracer import (
    BPF_PROGRAM,
    EBPFCollector,
    Unavailable,
    bcc_available,
    decode_perf_event,
)
from sentinel.collector.factory import build_collector
from sentinel.collector.proc_fallback import ProcCollector
from sentinel.collector.procfs import build_cgroup_index
from sentinel.config import Settings
from sentinel.errors import CollectorError, CollectorUnavailable
from sentinel.events import EventKind

from tests.support import CONTAINER_HEX, FIXED_TS

CGROUP_ID = 4242


def pack_event(
    kind: int,
    *,
    pid: int = 100,
    ppid: int = 1,
    uid: int = 1000,
    cgroup_id: int = CGROUP_ID,
    dport: int = 0,
    comm: bytes = b"bash",
    data: bytes = b"",
    argv: bytes = b"",
    daddr: bytes = b"\x00\x00\x00\x00",
) -> bytes:
    return ebpf_tracer.EVENT_STRUCT.pack(
        1_000_000_000,
        kind,
        pid,
        ppid,
        uid,
        cgroup_id,
        dport,
        comm,
        data,
        argv,
        daddr,
    )


def test_bcc_availability_is_reported_without_import_error() -> None:
    assert isinstance(bcc_available(), bool)
    error = ebpf_tracer.import_error()
    if bcc_available():
        assert error is None
    else:
        assert error is not None and "Error" in error


def test_collector_raises_clean_unavailable_or_constructs() -> None:
    assert Unavailable is CollectorUnavailable
    if EBPFCollector.is_available():
        collector = EBPFCollector(cgroup_index={})
        assert collector.name == "ebpf"
        collector.stop()
    else:
        with pytest.raises(Unavailable) as excinfo:
            EBPFCollector()
        assert "bcc" in excinfo.value.message.lower()
        assert excinfo.value.code == "collector_unavailable"


def test_bpf_program_covers_required_probes_and_metadata() -> None:
    for marker in (
        "sys_enter_execve",
        "sys_enter_openat",
        "kprobe__tcp_connect",
        "sentinel_events",
        "BPF_PERF_OUTPUT",
        "bpf_get_current_cgroup_id",
        "args->argv",
        "argv[i * 64]",
    ):
        assert marker in BPF_PROGRAM


def test_decode_exec_event_with_argv_and_cgroup() -> None:
    raw = pack_event(
        1,
        comm=b"bash",
        data=b"/bin/bash",
        argv=b"/bin/bash\x00-i\x00",
    )
    event = decode_perf_event(raw, now=FIXED_TS)
    assert event is not None
    assert event.kind is EventKind.EXEC
    assert event.comm == "bash"
    assert event.argv == ["/bin/bash", "-i"]
    assert event.exe == "/bin/bash"
    assert event.cgroup == "cgroup:4242"
    assert event.container_id is None
    assert event.ts == FIXED_TS


def test_decode_resolves_cgroup_id_to_container() -> None:
    cgroup_path = "/system.slice/docker-" + CONTAINER_HEX + ".scope"
    event = decode_perf_event(
        pack_event(1, data=b"/bin/sh", argv=b"/bin/sh\x00"),
        now=FIXED_TS,
        cgroup_index={CGROUP_ID: cgroup_path},
    )
    assert event is not None
    assert event.container_id == CONTAINER_HEX
    assert event.cgroup == cgroup_path


def test_decode_uses_wall_clock_not_boot_monotonic() -> None:
    first = decode_perf_event(pack_event(1, data=b"/bin/sh", argv=b"/bin/sh\x00"))
    assert first is not None
    assert first.ts.year >= 2020
    stamped = decode_perf_event(pack_event(1, data=b"/bin/sh", argv=b"/bin/sh\x00"), now=FIXED_TS)
    assert stamped is not None
    assert stamped.ts == FIXED_TS


def test_decode_connect_event() -> None:
    raw = pack_event(
        2,
        pid=321,
        comm=b"curl",
        dport=socket.htons(4444),
        daddr=socket.inet_aton("8.8.8.8"),
    )
    event = decode_perf_event(raw, now=FIXED_TS)
    assert event is not None
    assert event.kind is EventKind.CONNECT
    assert event.dest_ip == "8.8.8.8"
    assert event.dest_port == 4444
    assert event.proto == "tcp"
    assert event.cgroup == "cgroup:4242"


def test_decode_open_event_and_relative_path() -> None:
    event = decode_perf_event(
        pack_event(3, comm=b"cat", data=b"/etc/shadow"), now=FIXED_TS
    )
    assert event is not None
    assert event.kind is EventKind.OPEN
    assert event.path == "/etc/shadow"
    assert decode_perf_event(pack_event(3, data=b"relative/path")) is None


def test_decode_rejects_truncated_and_unknown_payloads() -> None:
    with pytest.raises(CollectorError):
        decode_perf_event(b"\x01\x02")
    with pytest.raises(CollectorError):
        decode_perf_event(pack_event(99))


def test_build_cgroup_index_maps_inodes(tmp_path) -> None:
    nested = tmp_path / "system.slice" / "docker-payload.scope"
    nested.mkdir(parents=True)
    index = build_cgroup_index(tmp_path)
    assert index[int(os.stat(tmp_path).st_ino)] == str(tmp_path)
    assert index[int(os.stat(nested).st_ino)] == str(nested)
    assert build_cgroup_index(tmp_path / "missing") == {}


def test_cgroup_index_refreshes_on_the_configured_cadence(monkeypatch) -> None:
    monkeypatch.setattr(ebpf_tracer, "_BPF", object())
    builds: list[dict[int, str]] = []

    def builder():
        builds.append({len(builds) + 1: "/cgroup"})
        return builds[-1]

    collector = EBPFCollector(cgroup_refresh_seconds=5.0, index_builder=builder)
    assert collector.cgroup_index == {1: "/cgroup"}
    assert len(builds) == 1
    collector._index_refreshed_at = 0.0
    assert collector.cgroup_index == {2: "/cgroup"}
    assert len(builds) == 2
    collector.stop()


def test_factory_prefers_proc_when_bcc_missing() -> None:
    settings = Settings.from_env({}).with_overrides(collector="proc")
    collector = build_collector(settings)
    assert isinstance(collector, ProcCollector)


def test_factory_auto_matches_availability() -> None:
    settings = Settings.from_env({}).with_overrides(collector="auto")
    collector = build_collector(settings)
    assert collector.name == ("ebpf" if bcc_available() else "proc")


def test_kernel_timestamp_field_is_not_used_as_epoch() -> None:
    event = decode_perf_event(pack_event(1, data=b"/bin/sh", argv=b"/bin/sh\x00"))
    assert event is not None
    assert event.ts != datetime.fromtimestamp(1_000_000_000 / 1_000_000_000, tz=UTC)
    assert event.ts.tzinfo is not None
