"""Optional eBPF collector built on bcc.

bcc is imported defensively: importing this module must always succeed on a
host without kernel headers, libbpf, or root. Constructing EBPFCollector when
bcc is missing raises Unavailable, a catchable CollectorUnavailable, and the
proc fallback stays fully functional.

The BPF program carries the numeric cgroup id and a bounded copy of the execve
argv vector. Userspace resolves the cgroup id to a path (and therefore to a
container id) with build_cgroup_index(), while wall-clock timestamps are stamped
in userspace because bpf_ktime_get_ns() is boot-monotonic.
"""

from __future__ import annotations

import queue
import socket
import struct
import threading
import time
from collections import deque

from sentinel.collector.base import BaseCollector
from sentinel.collector.procfs import build_cgroup_index, parse_container_id
from sentinel.errors import CollectorError, CollectorUnavailable
from sentinel.events import Event, EventKind, EventSource, ProcessNode, utc_now

try:
    from bcc import BPF as _BPF  # type: ignore[import-not-found]

    _BCC_IMPORT_ERROR: str | None = None
except Exception as exc:  # ImportError, OSError from missing libbpf, and more
    _BPF = None
    _BCC_IMPORT_ERROR = type(exc).__name__ + ": " + str(exc)

Unavailable = CollectorUnavailable

BPF_PROGRAM = """
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <linux/fs.h>
#include <net/sock.h>

enum sentinel_kind {
    SENTINEL_EXEC = 1,
    SENTINEL_CONNECT = 2,
    SENTINEL_OPEN = 3,
};

struct sentinel_event_t {
    u64 ts;
    u32 kind;
    u32 pid;
    u32 ppid;
    u32 uid;
    u64 cgroup_id;
    u16 dport;
    char comm[16];
    char data[512];
    char argv[512];
    u8 daddr[4];
};

BPF_PERF_OUTPUT(sentinel_events);

static inline void fill_common(struct sentinel_event_t *event) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    event->ts = bpf_ktime_get_ns();
    event->pid = pid_tgid >> 32;
    event->ppid = task->real_parent->pid;
    event->uid = bpf_get_current_uid_gid();
    event->cgroup_id = bpf_get_current_cgroup_id();
    bpf_get_current_comm(&event->comm, sizeof(event->comm));
}

TRACEPOINT_PROBE(syscalls, sys_enter_execve) {
    struct sentinel_event_t event = {};
    fill_common(&event);
    event.kind = SENTINEL_EXEC;
    bpf_probe_read_user_str(&event.data, sizeof(event.data), args->filename);
    const char *const *argv = args->argv;
#pragma unroll
    for (int i = 0; i < 8; i++) {
        const char *arg = NULL;
        bpf_probe_read_user(&arg, sizeof(arg), &argv[i]);
        if (arg == NULL) {
            break;
        }
        bpf_probe_read_user_str(&event.argv[i * 64], 64, arg);
    }
    sentinel_events.perf_submit(args, &event, sizeof(event));
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_openat) {
    struct sentinel_event_t event = {};
    fill_common(&event);
    event.kind = SENTINEL_OPEN;
    bpf_probe_read_user_str(&event.data, sizeof(event.data), args->filename);
    sentinel_events.perf_submit(args, &event, sizeof(event));
    return 0;
}

int kprobe__tcp_connect(struct pt_regs *ctx, struct sock *sk) {
    u16 family = 0;
    bpf_probe_read_kernel(&family, sizeof(family), &sk->__sk_common.skc_family);
    if (family != AF_INET) {
        return 0;
    }
    struct sentinel_event_t event = {};
    fill_common(&event);
    event.kind = SENTINEL_CONNECT;
    event.dport = sk->__sk_common.skc_dport;
    bpf_probe_read_kernel(&event.daddr, sizeof(event.daddr), &sk->__sk_common.skc_daddr);
    sentinel_events.perf_submit(ctx, &event, sizeof(event));
    return 0;
}
"""

# Layout mirrors struct sentinel_event_t with standard sizes and no padding:
# ts, kind, pid, ppid, uid, cgroup_id, dport, comm, data, argv, daddr.
EVENT_STRUCT = struct.Struct("=QIIIIQH16s512s512s4s")

_KIND_MAP = {
    1: EventKind.EXEC,
    2: EventKind.CONNECT,
    3: EventKind.OPEN,
}


def bcc_available() -> bool:
    """True when the bcc Python bindings imported successfully."""
    return _BPF is not None


def import_error() -> str | None:
    """Human-readable reason bcc is unavailable, or None when it loaded."""
    return _BCC_IMPORT_ERROR


def _decode_text(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("utf-8", "replace")


def _decode_argv(raw: bytes) -> list[str]:
    parts = [part.decode("utf-8", "replace") for part in raw.split(b"\x00") if part]
    return parts[:32]


def decode_perf_event(
    raw: bytes,
    *,
    now=None,
    cgroup_index: dict[int, str] | None = None,
) -> Event | None:
    """Decode one perf event produced by BPF_PROGRAM into a normalized Event.

    Returns None for events the normalized schema cannot represent, such as a
    relative openat path. Raises CollectorError for truncated or unknown data.
    Wall-clock time comes from the userspace clock because the BPF timestamp is
    boot-monotonic; passing now keeps tests deterministic.
    """
    if len(raw) < EVENT_STRUCT.size:
        raise CollectorError(
            "perf event payload is shorter than the event struct",
            details={"received": len(raw), "expected": EVENT_STRUCT.size},
        )
    (
        _ts_ns,
        kind_id,
        pid,
        ppid,
        uid,
        cgroup_id,
        dport_be,
        comm_raw,
        data_raw,
        argv_raw,
        daddr,
    ) = EVENT_STRUCT.unpack(raw[: EVENT_STRUCT.size])
    kind = _KIND_MAP.get(kind_id)
    if kind is None:
        raise CollectorError("unknown perf event kind", details={"kind": kind_id})
    comm = _decode_text(comm_raw) or "unknown"
    data = _decode_text(data_raw)
    cgroup_path = (cgroup_index or {}).get(int(cgroup_id))
    container_id = parse_container_id(cgroup_path) if cgroup_path else None
    if cgroup_path:
        cgroup_value = cgroup_path[:1024]
    else:
        cgroup_value = "cgroup:" + str(cgroup_id)
    timestamp = now or utc_now()
    common = {
        "ts": timestamp,
        "pid": int(pid),
        "ppid": int(ppid),
        "uid": int(uid),
        "comm": comm[:64],
        "source": EventSource.EBPF,
        "container_id": container_id,
        "cgroup": cgroup_value,
    }
    if kind is EventKind.CONNECT:
        return Event(
            kind=kind,
            dest_ip=socket.inet_ntoa(daddr),
            dest_port=socket.ntohs(int(dport_be)),
            proto="tcp",
            **common,
        )
    if kind is EventKind.OPEN:
        if not data.startswith("/"):
            return None
        return Event(kind=kind, path=data, **common)
    argv = _decode_argv(argv_raw)
    if not argv and data:
        argv = [data]
    return Event(kind=kind, argv=argv, exe=data or None, **common)


class EBPFCollector(BaseCollector):
    """Trace execve, openat, and tcp_connect with a bcc-loaded BPF program."""

    name = "ebpf"

    def __init__(
        self,
        poll_interval: float = 0.5,
        bpf_program: str = BPF_PROGRAM,
        cgroup_index: dict[int, str] | None = None,
        cgroup_refresh_seconds: float = 30.0,
        index_builder=None,
        clock=utc_now,
    ) -> None:
        if not bcc_available():
            raise Unavailable(
                "bcc is not available on this host; install the optional bpf extra "
                "(pip install .[bpf]) with kernel headers, or use "
                "SENTINEL_COLLECTOR=proc for the unprivileged fallback",
                details={"import_error": _BCC_IMPORT_ERROR},
            )
        self._poll_interval = poll_interval
        self._bpf_program = bpf_program
        self._cgroup_index = cgroup_index
        self._cgroup_refresh_seconds = max(1.0, float(cgroup_refresh_seconds))
        self._index_builder = index_builder or build_cgroup_index
        self._index_refreshed_at = 0.0
        self._clock = clock
        self._bpf = None
        self._running = False
        self._pending: queue.Queue[Event] = queue.Queue(maxsize=10000)
        self._dropped = 0
        self._recent_execs: deque[ProcessNode] = deque(maxlen=2048)
        self._recent_lock = threading.Lock()

    @staticmethod
    def is_available() -> bool:
        return bcc_available()

    @property
    def dropped(self) -> int:
        return self._dropped

    @property
    def cgroup_index(self) -> dict[int, str]:
        self._refresh_cgroup_index()
        return self._cgroup_index or {}

    def _refresh_cgroup_index(self, force: bool = False) -> None:
        stale = time.monotonic() - self._index_refreshed_at >= self._cgroup_refresh_seconds
        if self._cgroup_index is not None and not force and not stale:
            return
        self._cgroup_index = self._index_builder()
        self._index_refreshed_at = time.monotonic()

    def start(self) -> None:
        if self._bpf is not None:
            return
        self._refresh_cgroup_index(force=True)  # materialize before events arrive
        try:
            from bcc import BPF  # local import: module import stays bcc-free
        except Exception as exc:
            raise Unavailable(
                "bcc disappeared after import",
                details={"error": str(exc)},
            ) from exc
        self._bpf = BPF(text=self._bpf_program)
        self._bpf["sentinel_events"].open_perf_buffer(self._on_event, page_cnt=64)
        self._running = True

    def stop(self) -> None:
        self._running = False
        if self._bpf is not None:
            try:
                self._bpf.cleanup()
            finally:
                self._bpf = None

    def collect(self) -> list[Event]:
        if self._bpf is None:
            raise Unavailable("eBPF collector is not started")
        self._refresh_cgroup_index()
        timeout_ms = max(1, int(self._poll_interval * 1000))
        self._bpf.perf_buffer_poll(timeout=timeout_ms)
        events: list[Event] = []
        while len(events) < 5000:
            try:
                events.append(self._pending.get_nowait())
            except queue.Empty:
                break
        return events

    def snapshot(self) -> list[ProcessNode]:
        with self._recent_lock:
            latest: dict[int, ProcessNode] = {}
            for node in self._recent_execs:
                latest[node.pid] = node
        return [latest[pid] for pid in sorted(latest)]

    def _on_event(self, cpu, data, size) -> None:
        try:
            event = decode_perf_event(
                bytes(data),
                now=self._clock(),
                cgroup_index=self.cgroup_index,
            )
        except CollectorError:
            return
        if event is None:
            return
        if event.kind is EventKind.EXEC:
            node = ProcessNode(
                pid=event.pid,
                ppid=event.ppid,
                comm=event.comm,
                uid=event.uid,
                container_id=event.container_id,
                argv=event.argv[:64],
                exe=event.exe,
            )
            with self._recent_lock:
                self._recent_execs.append(node)
        try:
            self._pending.put_nowait(event)
        except queue.Full:
            self._dropped += 1
            try:
                self._pending.get_nowait()
                self._pending.put_nowait(event)
            except queue.Empty:
                return
