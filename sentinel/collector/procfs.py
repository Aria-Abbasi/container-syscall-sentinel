"""Parsing primitives for /proc, including /proc/net/tcp hex decoding.

The kernel prints socket addresses as uppercase hex in host byte order. IPv4
addresses are a single little-endian 32-bit word, so 0100007F is 127.0.0.1.
IPv6 is printed as four 32-bit words, each little-endian, so ::1 appears as
00000000000000000000000001000000.
"""

from __future__ import annotations

import os
import re
import socket
from dataclasses import dataclass
from pathlib import Path

from sentinel.errors import ProcParseError

PROC_ROOT = Path("/proc")

_IPV4_RE = re.compile(r"^[0-9A-Fa-f]{8}$")
_IPV6_RE = re.compile(r"^[0-9A-Fa-f]{32}$")
_PORT_RE = re.compile(r"^[0-9A-Fa-f]{4}$")
_CONTAINER_HEX_RE = re.compile(r"(?<![0-9a-f])([0-9a-f]{64})(?![0-9a-f])")

TCP_STATES: dict[str, str] = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "04": "FIN_WAIT1",
    "05": "FIN_WAIT2",
    "06": "TIME_WAIT",
    "07": "CLOSE",
    "08": "CLOSE_WAIT",
    "09": "LAST_ACK",
    "0A": "LISTEN",
    "0B": "CLOSING",
}

CONNECTABLE_STATES = frozenset({"ESTABLISHED", "SYN_SENT", "SYN_RECV", "CLOSE_WAIT"})


@dataclass(frozen=True)
class TcpEntry:
    """One decoded row from /proc/net/tcp or /proc/net/tcp6."""

    family: str
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    state: str
    uid: int
    inode: int

    def is_connectable(self) -> bool:
        return self.state in CONNECTABLE_STATES

    def as_dict(self) -> dict[str, object]:
        return {
            "family": self.family,
            "local_ip": self.local_ip,
            "local_port": self.local_port,
            "remote_ip": self.remote_ip,
            "remote_port": self.remote_port,
            "state": self.state,
            "uid": self.uid,
            "inode": self.inode,
        }


@dataclass(frozen=True)
class ProcStat:
    """The subset of /proc/PID/stat the collector actually consumes."""

    pid: int
    comm: str
    state: str
    ppid: int


def decode_proc_ipv4(hex_address: str) -> str:
    """Decode the kernel little-endian 32-bit IPv4 representation."""
    if not _IPV4_RE.match(hex_address):
        raise ProcParseError(
            "invalid IPv4 address in /proc/net/tcp",
            details={"value": hex_address},
        )
    return socket.inet_ntop(socket.AF_INET, bytes.fromhex(hex_address)[::-1])


def decode_proc_ipv6(hex_address: str) -> str:
    """Decode four little-endian 32-bit words into an IPv6 address."""
    if not _IPV6_RE.match(hex_address):
        raise ProcParseError(
            "invalid IPv6 address in /proc/net/tcp6",
            details={"value": hex_address},
        )
    raw = bytes.fromhex(hex_address)
    packed = b"".join(raw[offset:offset + 4][::-1] for offset in range(0, 16, 4))
    return socket.inet_ntop(socket.AF_INET6, packed)


def decode_endpoint(token: str, family: str = "tcp") -> tuple[str, int]:
    """Decode an ADDR:PORT token from a /proc/net socket table."""
    if ":" not in token:
        raise ProcParseError("socket endpoint is missing a port", details={"value": token})
    address_hex, port_hex = token.rsplit(":", 1)
    if not _PORT_RE.match(port_hex):
        raise ProcParseError("invalid hex port in socket endpoint", details={"value": token})
    port = int(port_hex, 16)
    if family in {"tcp6", "udp6"}:
        return decode_proc_ipv6(address_hex), port
    return decode_proc_ipv4(address_hex), port


def parse_net_tcp(text: str, family: str = "tcp") -> list[TcpEntry]:
    """Parse a /proc/net/tcp(6) table, skipping malformed data rows."""
    entries: list[TcpEntry] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split()
        if len(parts) < 10 or not parts[0].rstrip(":").isdigit():
            continue
        try:
            local_ip, local_port = decode_endpoint(parts[1], family)
            remote_ip, remote_port = decode_endpoint(parts[2], family)
            state = TCP_STATES.get(parts[3].upper(), parts[3].upper())
            uid = int(parts[7])
            inode = int(parts[9])
        except (ProcParseError, ValueError):
            continue
        entries.append(
            TcpEntry(
                family=family,
                local_ip=local_ip,
                local_port=local_port,
                remote_ip=remote_ip,
                remote_port=remote_port,
                state=state,
                uid=uid,
                inode=inode,
            )
        )
    return entries


def read_net_tcp(root: str | Path, name: str) -> list[TcpEntry]:
    path = Path(root) / "net" / name
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise ProcParseError(
            "cannot read socket table",
            details={"path": str(path), "error": str(exc)},
        ) from exc
    return parse_net_tcp(text, name)


def read_connections(root: str | Path = PROC_ROOT) -> dict[int, TcpEntry]:
    """Map socket inode to its decoded TCP entry for both address families."""
    root_path = Path(root)
    connections: dict[int, TcpEntry] = {}
    for name in ("tcp", "tcp6"):
        if not (root_path / "net" / name).is_file():
            continue
        for entry in read_net_tcp(root_path, name):
            connections.setdefault(entry.inode, entry)
    return connections


def parse_proc_stat(text: str) -> ProcStat:
    """Parse /proc/PID/stat, tolerating spaces and parentheses in comm."""
    open_paren = text.find("(")
    close_paren = text.rfind(")")
    if open_paren < 0 or close_paren <= open_paren:
        raise ProcParseError("malformed /proc stat line: missing comm parentheses")
    pid_text = text[:open_paren].strip()
    comm = text[open_paren + 1:close_paren]
    rest = text[close_paren + 1:].split()
    if not pid_text.isdigit() or len(rest) < 2:
        raise ProcParseError("malformed /proc stat line: missing pid or ppid")
    try:
        ppid = int(rest[1])
    except ValueError as exc:
        raise ProcParseError("malformed /proc stat line: ppid is not an integer") from exc
    return ProcStat(pid=int(pid_text), comm=comm, state=rest[0], ppid=ppid)


def read_proc_stat(root: str | Path, pid: int) -> ProcStat:
    path = Path(root) / str(pid) / "stat"
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise ProcParseError(
            "cannot read process stat",
            details={"pid": pid, "error": str(exc)},
        ) from exc
    return parse_proc_stat(text)


def read_cmdline(root: str | Path, pid: int) -> list[str]:
    """Read the NUL-separated argv vector from /proc/PID/cmdline."""
    path = Path(root) / str(pid) / "cmdline"
    try:
        raw = path.read_bytes()
    except OSError:
        return []
    if not raw:
        return []
    parts = raw.split(b"\x00")
    while parts and parts[-1] == b"":
        parts.pop()
    return [part.decode("utf-8", "surrogateescape") for part in parts]


def read_status_uid(root: str | Path, pid: int) -> int:
    """Return the real UID from /proc/PID/status."""
    path = Path(root) / str(pid) / "status"
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise ProcParseError(
            "cannot read process status",
            details={"pid": pid, "error": str(exc)},
        ) from exc
    for line in text.splitlines():
        if not line.startswith("Uid:"):
            continue
        fields = line.split()
        if len(fields) < 2 or not fields[1].isdigit():
            break
        return int(fields[1])
    raise ProcParseError(
        "process status has no valid Uid line",
        details={"pid": pid},
    )


def read_cgroup(root: str | Path, pid: int) -> str | None:
    """Return the unified-hierarchy cgroup path for a process."""
    path = Path(root) / str(pid) / "cgroup"
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    fallback: str | None = None
    for line in text.splitlines():
        parts = line.split(":", 2)
        if len(parts) != 3:
            continue
        hierarchy, controllers, cgroup_path = parts
        cgroup_path = cgroup_path.strip()
        if not cgroup_path:
            continue
        if hierarchy == "0" or controllers == "":
            return cgroup_path
        if fallback is None:
            fallback = cgroup_path
    return fallback


def parse_container_id(cgroup_text: str | None) -> str | None:
    """Extract a 64-hex container id from a cgroup path.

    Handles docker-<id>.scope, /docker/<id>, cri-containerd-<id>.scope, and
    Kubernetes /kubepods/.../<id> layouts. Pod UIDs are rejected because they
    contain dashes and are not 64 hex characters.
    """
    if not cgroup_text:
        return None
    matches = _CONTAINER_HEX_RE.findall(cgroup_text.lower())
    if not matches:
        return None
    return matches[-1]


def read_container_id(root: str | Path, pid: int) -> str | None:
    return parse_container_id(read_cgroup(root, pid))


def read_fd_links(root: str | Path, pid: int) -> dict[int, str]:
    """Map file descriptor number to its symlink target for one process."""
    fd_dir = Path(root) / str(pid) / "fd"
    try:
        names = os.listdir(fd_dir)
    except OSError:
        return {}
    links: dict[int, str] = {}
    for name in names:
        if not name.isdigit():
            continue
        try:
            target = os.readlink(fd_dir / name)
        except OSError:
            continue
        links[int(name)] = target
    return links


def fd_socket_inodes(fd_links: dict[int, str]) -> dict[int, int]:
    """Extract socket:[inode] descriptors from a fd link map."""
    inodes: dict[int, int] = {}
    for fd, target in fd_links.items():
        if not target.startswith("socket:[") or not target.endswith("]"):
            continue
        inner = target[len("socket:["):-1]
        if inner.isdigit():
            inodes[fd] = int(inner)
    return inodes


def build_cgroup_index(root: str | Path = "/sys/fs/cgroup") -> dict[int, str]:
    """Map numeric cgroup ids (kernfs inode numbers) to cgroup paths.

    bpf_get_current_cgroup_id() returns the kernfs inode of the process cgroup,
    so a walk of the cgroup mount gives userspace the path and container id.
    """
    index: dict[int, str] = {}
    base = Path(root)
    if not base.is_dir():
        return index
    for dirpath, _dirnames, _filenames in os.walk(base):
        try:
            inode = os.stat(dirpath).st_ino
        except OSError:
            continue
        index[int(inode)] = dirpath
    return index


def read_exe(root: str | Path, pid: int) -> str | None:
    try:
        return os.readlink(Path(root) / str(pid) / "exe")
    except OSError:
        return None


def list_pids(root: str | Path = PROC_ROOT) -> list[int]:
    """List numeric /proc entries in ascending order."""
    try:
        names = os.listdir(Path(root))
    except OSError as exc:
        raise ProcParseError(
            "cannot list /proc",
            details={"path": str(root), "error": str(exc)},
        ) from exc
    return sorted(int(name) for name in names if name.isdigit())
