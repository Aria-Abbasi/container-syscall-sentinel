"""Unprivileged /proc polling collector producing normalized events."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from sentinel.collector.base import BaseCollector
from sentinel.collector.procfs import (
    TcpEntry,
    fd_socket_inodes,
    list_pids,
    parse_container_id,
    read_cgroup,
    read_cmdline,
    read_connections,
    read_exe,
    read_fd_links,
    read_proc_stat,
    read_status_uid,
)
from sentinel.errors import CollectorUnavailable, ProcParseError
from sentinel.events import Event, EventKind, EventSource, ProcessNode, utc_now
from sentinel.paths import DEFAULT_SENSITIVE_PATTERNS, is_sensitive_path

_PSEUDO_FD_PREFIXES = ("socket:[", "pipe:[", "anon_inode:")


@dataclass
class ProcessSample:
    """One process-table row captured during a poll."""

    pid: int
    ppid: int
    comm: str
    uid: int
    cgroup: str | None
    container_id: str | None
    argv: list[str] = field(default_factory=list)
    exe: str | None = None
    fd_links: dict[int, str] = field(default_factory=dict)
    socket_inodes: dict[int, int] = field(default_factory=dict)


class ProcCollector(BaseCollector):
    """Poll /proc and diff the result into exec, connect, and open events.

    The collector keeps per-PID dedupe sets so a long-lived socket or file
    descriptor is reported once instead of on every poll. State is pruned when
    a PID disappears, which bounds memory to the live process table.
    """

    name = "proc"

    def __init__(
        self,
        proc_root: str | Path = "/proc",
        poll_interval: float = 2.0,
        emit_initial: bool = False,
        sensitive_paths: tuple[str, ...] = DEFAULT_SENSITIVE_PATTERNS,
        max_processes: int = 4096,
        clock=utc_now,
    ) -> None:
        self._root = Path(proc_root)
        self._poll_interval = poll_interval
        self._emit_initial = emit_initial
        self._sensitive_paths = sensitive_paths
        self._max_processes = max_processes
        self._clock = clock
        self._running = False
        self._last_snapshot: dict[int, ProcessSample] | None = None
        self._seen_connections: dict[int, set[tuple[str, int, str]]] = {}
        self._seen_opens: dict[int, set[str]] = {}
        self._scan_errors = 0

    @property
    def poll_interval(self) -> float:
        return self._poll_interval

    @property
    def proc_root(self) -> Path:
        return self._root

    @property
    def scan_errors(self) -> int:
        return self._scan_errors

    def start(self) -> None:
        if not self._root.is_dir():
            raise CollectorUnavailable(
                "proc filesystem root is not readable; mount /proc or point "
                "SENTINEL_PROC_ROOT at a readable procfs",
                details={"proc_root": str(self._root)},
            )
        self._running = True

    def stop(self) -> None:
        self._running = False

    def collect(self) -> list[Event]:
        now = self._clock()
        current = self._scan()
        events: list[Event] = []
        previous = self._last_snapshot
        if previous is None:
            if self._emit_initial:
                for pid in sorted(current):
                    events.append(self._exec_event(current[pid], now))
        else:
            for pid in sorted(current):
                if pid not in previous:
                    events.append(self._exec_event(current[pid], now))
            for pid in sorted(previous):
                if pid not in current:
                    events.append(self._exit_event(previous[pid], now))

        connections = read_connections(self._root)
        for pid in sorted(current):
            sample = current[pid]
            seen_remote = self._seen_connections.setdefault(pid, set())
            for fd in sorted(sample.socket_inodes):
                entry = connections.get(sample.socket_inodes[fd])
                if entry is None or not entry.is_connectable():
                    continue
                remote_key = (entry.remote_ip, entry.remote_port, entry.state)
                if remote_key in seen_remote:
                    continue
                seen_remote.add(remote_key)
                events.append(self._connect_event(sample, entry, now))
            seen_paths = self._seen_opens.setdefault(pid, set())
            for fd in sorted(sample.fd_links):
                target = sample.fd_links[fd]
                if target.startswith(_PSEUDO_FD_PREFIXES):
                    continue
                if not is_sensitive_path(target, self._sensitive_paths):
                    continue
                if target in seen_paths:
                    continue
                seen_paths.add(target)
                events.append(self._open_event(sample, target, now))

        for pid in list(self._seen_connections):
            if pid not in current:
                del self._seen_connections[pid]
        for pid in list(self._seen_opens):
            if pid not in current:
                del self._seen_opens[pid]

        self._last_snapshot = current
        return events

    def snapshot(self) -> list[ProcessNode]:
        samples = self._last_snapshot if self._last_snapshot is not None else self._scan()
        return [
            ProcessNode(
                pid=sample.pid,
                ppid=sample.ppid,
                comm=sample.comm[:64],
                uid=sample.uid,
                container_id=sample.container_id,
                argv=sample.argv[:64],
                exe=sample.exe,
            )
            for sample in (samples[pid] for pid in sorted(samples))
        ]

    def _scan(self) -> dict[int, ProcessSample]:
        samples: dict[int, ProcessSample] = {}
        for pid in list_pids(self._root):
            if len(samples) >= self._max_processes:
                break
            try:
                stat = read_proc_stat(self._root, pid)
                uid = read_status_uid(self._root, pid)
            except ProcParseError:
                self._scan_errors += 1
                continue
            cgroup = read_cgroup(self._root, pid)
            fd_links = read_fd_links(self._root, pid)
            samples[pid] = ProcessSample(
                pid=pid,
                ppid=stat.ppid,
                comm=stat.comm,
                uid=uid,
                cgroup=cgroup,
                container_id=parse_container_id(cgroup),
                argv=read_cmdline(self._root, pid),
                exe=read_exe(self._root, pid),
                fd_links=fd_links,
                socket_inodes=fd_socket_inodes(fd_links),
            )
        return samples

    def _exec_event(self, sample: ProcessSample, now) -> Event:
        return Event(
            ts=now,
            kind=EventKind.EXEC,
            pid=sample.pid,
            ppid=sample.ppid,
            uid=sample.uid,
            comm=sample.comm[:64] or "unknown",
            source=EventSource.PROC,
            container_id=sample.container_id,
            cgroup=sample.cgroup,
            argv=sample.argv,
            exe=sample.exe,
        )

    def _exit_event(self, sample: ProcessSample, now) -> Event:
        return Event(
            ts=now,
            kind=EventKind.EXIT,
            pid=sample.pid,
            ppid=sample.ppid,
            uid=sample.uid,
            comm=sample.comm[:64] or "unknown",
            source=EventSource.PROC,
            container_id=sample.container_id,
            cgroup=sample.cgroup,
        )

    def _connect_event(self, sample: ProcessSample, entry: TcpEntry, now) -> Event:
        return Event(
            ts=now,
            kind=EventKind.CONNECT,
            pid=sample.pid,
            ppid=sample.ppid,
            uid=sample.uid,
            comm=sample.comm[:64] or "unknown",
            source=EventSource.PROC,
            container_id=sample.container_id,
            cgroup=sample.cgroup,
            dest_ip=entry.remote_ip,
            dest_port=entry.remote_port,
            proto="tcp",
        )

    def _open_event(self, sample: ProcessSample, path: str, now) -> Event:
        return Event(
            ts=now,
            kind=EventKind.OPEN,
            pid=sample.pid,
            ppid=sample.ppid,
            uid=sample.uid,
            comm=sample.comm[:64] or "unknown",
            source=EventSource.PROC,
            container_id=sample.container_id,
            cgroup=sample.cgroup,
            path=path,
        )
