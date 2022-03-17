"""Synthetic procfs trees and normalized event factories for the test suite."""

from __future__ import annotations

import shutil
import socket
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path

from sentinel.events import Event, EventKind, EventSource

FIXED_TS = datetime(2022, 2, 16, 12, 0, tzinfo=UTC)
CONTAINER_HEX = "9f8e7d6c5b4a39281706f5e4d3c2b1a0" * 2
OTHER_CONTAINER_HEX = "0123456789abcdef" * 4

TCP_HEADER = (
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt"
    "   uid  timeout inode"
)


def hex_endpoint(ip: str, port: int, family: str = "tcp") -> str:
    """Encode an address the way the kernel prints it in /proc/net/tcp(6)."""
    if family in {"tcp6", "udp6"}:
        raw = socket.inet_pton(socket.AF_INET6, ip)
        encoded = "".join(raw[offset:offset + 4][::-1].hex() for offset in range(0, 16, 4))
    else:
        encoded = socket.inet_aton(ip)[::-1].hex()
    return encoded.upper() + ":" + format(port, "04X")


def write_net_tcp(
    root: Path,
    rows: Sequence[tuple[str, str, str, int, int]],
    family: str = "tcp",
) -> None:
    """Write a socket table; rows are (local, remote, state, uid, inode)."""
    table = [TCP_HEADER]
    for index, (local, remote, state, uid, inode) in enumerate(rows, start=1):
        table.append(
            f"{index:4d}: {local} {remote} {state} 00000000:00000000 00:00000000"
            f" 00000000 {uid:6d} 0 {inode}"
        )
    net = root / "net"
    net.mkdir(parents=True, exist_ok=True)
    (net / family).write_text("\n".join(table) + "\n", encoding="utf-8")


def add_process(
    root: Path,
    pid: int,
    comm: str,
    *,
    ppid: int = 1,
    uid: int = 1000,
    cgroup: str | None = None,
    argv: Sequence[str] | None = None,
    exe: str | None = None,
    fds: Mapping[int, str] | None = None,
) -> Path:
    """Create a minimal but structurally real /proc/PID directory."""
    directory = root / str(pid)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "stat").write_text(
        f"{pid} ({comm}) S {ppid} 0 0 0 0 0 0 0 0\n", encoding="utf-8"
    )
    (directory / "status").write_text(
        f"Name:\t{comm}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n", encoding="utf-8"
    )
    if cgroup is not None:
        (directory / "cgroup").write_text("0::" + cgroup + "\n", encoding="utf-8")
    if argv is not None:
        (directory / "cmdline").write_bytes(
            b"\x00".join(item.encode("utf-8") for item in argv) + b"\x00"
        )
    if exe is not None:
        (directory / "exe").symlink_to(exe)
    fd_dir = directory / "fd"
    fd_dir.mkdir()
    for fd, target in (fds or {}).items():
        (fd_dir / str(fd)).symlink_to(target)
    return directory


def remove_process(root: Path, pid: int) -> None:
    shutil.rmtree(root / str(pid))


def build_proc_fixture(root: Path) -> Path:
    """Two containerized processes with one sensitive read and two sockets."""
    cgroup = "/system.slice/docker-" + CONTAINER_HEX + ".scope"
    add_process(
        root,
        100,
        "nginx",
        ppid=1,
        uid=101,
        cgroup=cgroup,
        argv=["nginx", "-g", "daemon off;"],
        exe="/usr/sbin/nginx",
        fds={1: "/dev/null", 3: "socket:[5555]"},
    )
    add_process(
        root,
        101,
        "bash",
        ppid=100,
        uid=101,
        cgroup=cgroup,
        argv=["bash", "-i"],
        exe="/usr/bin/bash",
        fds={3: "/etc/shadow", 4: "socket:[6666]"},
    )
    write_net_tcp(
        root,
        [
            (
                hex_endpoint("172.17.0.2", 50001),
                hex_endpoint("10.0.0.5", 443),
                "01",
                101,
                5555,
            ),
            (
                hex_endpoint("172.17.0.2", 50002),
                hex_endpoint("8.8.8.8", 4444),
                "01",
                101,
                6666,
            ),
            (
                hex_endpoint("0.0.0.0", 8080),
                hex_endpoint("0.0.0.0", 0),
                "0A",
                0,
                7777,
            ),
        ],
    )
    return root


def make_event(kind: EventKind, **overrides: object) -> Event:
    payload: dict[str, object] = {
        "ts": FIXED_TS,
        "pid": 100,
        "ppid": 1,
        "uid": 1000,
        "comm": "bash",
        "source": EventSource.PROC,
    }
    if kind is EventKind.CONNECT:
        payload.update({"comm": "curl", "dest_ip": "8.8.8.8", "dest_port": 4444, "proto": "tcp"})
    elif kind is EventKind.OPEN:
        payload.update({"comm": "cat", "path": "/etc/shadow"})
    payload.update(overrides)
    return Event(kind=kind, **payload)


def exec_event(**overrides: object) -> Event:
    return make_event(EventKind.EXEC, **overrides)


def connect_event(**overrides: object) -> Event:
    return make_event(EventKind.CONNECT, **overrides)


def open_event(**overrides: object) -> Event:
    return make_event(EventKind.OPEN, **overrides)
