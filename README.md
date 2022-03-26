# Container Syscall Sentinel

Container runtime anomaly detection with eBPF and /proc collectors, YAML detection rules,
server-sent event alerts, SQLite persistence, and a live React dashboard.

Containers share the host kernel, so a compromise inside a container shows up as ordinary
syscalls on the host. Container Syscall Sentinel turns those syscalls into a normalized event
stream, evaluates a versioned rule pack against every event, and surfaces scored alerts grouped
by container. It runs with an unprivileged /proc poller for CI and developer laptops, and with an
optional bcc/eBPF tracer on Linux hosts that can load BPF programs.

## Why this exists

Audit daemons see processes, but they do not understand container boundaries. Kubernetes audit
logs see API verbs, but not the syscall that read `/etc/shadow` or opened the Docker socket. The
gap between "a pod is running" and "a process inside that pod just spawned a shell and dialed an
external address on port 4444" is exactly where container runtime attacks live.

Sentinel closes that gap with three properties:

- **One normalized schema for two collectors.** eBPF and /proc both emit the same
  `Event` model, so a single rule pack works on privileged hosts and in unprivileged CI.
- **Rules are data, not code.** Detection logic lives in validated YAML with allowlists,
  severity scoring, and per-container aggregation, so operators can tune it without a redeploy.
- **Alerts stream, storage is durable.** Every event and alert lands in SQLite, while the
  dashboard consumes `/api/alerts/stream` with heartbeat, replay, and clean disconnect handling.

## Features

- Real `/proc` parsing: process table, `stat` with spaces in `comm`, `status` UIDs,
  `cmdline`, `cgroup` container ids, file descriptor targets, and
  `/proc/net/tcp` + `/proc/net/tcp6` hex address decoding.
- Optional bcc collector for `execve`, `openat`, and `tcp_connect`; bcc is imported defensively and
  constructing the tracer without it raises a catchable `CollectorUnavailable`.
- Five production-shaped rules covering interactive shells in web containers, runtime package
  manager installs, external connections on uncommon ports, credential file reads, and container
  runtime socket access.
- Additive risk scoring with root-UID, external-destination, and sensitive-path modifiers.
- Allowlists evaluated before alerts, with suppression counters exposed in engine statistics.
- Per-container, per-process, or per-rule alert coalescing to keep the feed readable.
- FastAPI REST for events, alerts, rules, containers, stats, and process snapshots.
- SSE stream with replay of recent alerts, heartbeat comments, bounded per-subscriber queues, and
  cleanup on disconnect or task cancellation.
- SQLite persistence in WAL mode with `PRAGMA user_version` migrations, parameterized queries, and
  thread-safe writes.
- React dashboard with a collapsible process tree, severity filters, container grouping, alert
  pagination, and a rule inspector with live enable/disable toggles.
- Optional bearer authentication using constant-time comparison. The dashboard prompts for the
  token and sends it as an `Authorization` header; tokens are never accepted in URLs.

## Architecture

```mermaid
flowchart LR
  subgraph Kernel["Kernel telemetry"]
    PROC["/proc<br/>process table, net/tcp, fds, cgroups"]
    BPF["eBPF tracepoints<br/>execve, openat, tcp_connect"]
  end
  PROC --> PC["ProcCollector<br/>diff, dedupe, hex decode"]
  BPF --> EC["EBPFCollector<br/>perf ring buffer"]
  PC --> EV["Normalized Event<br/>exec, connect, open, exit"]
  EC --> EV
  EV --> RE["Rule engine<br/>allowlists, scoring, coalescing"]
  RE --> AL["Alerts"]
  AL --> DB[("SQLite WAL<br/>events, alerts, containers, rules")]
  AL --> BROKER["AlertBroker<br/>bounded queues"]
  DB --> REST["FastAPI REST"]
  BROKER --> SSE["SSE /api/alerts/stream<br/>heartbeat and replay"]
  REST --> UI["React dashboard<br/>process tree, feed, rules"]
  SSE --> UI
```

The data path is deliberately one-way: collectors never write to the database, and the rule
engine never performs I/O. The monitor owns the poll, and the API owns storage and transport.
That split is what makes the poller testable against a fake `/proc` root and the rule engine
testable against synthetic events.

## How it works

### Normalized events

Every observation becomes one immutable `Event`:

| Field | Meaning |
| --- | --- |
| `kind` | `exec`, `connect`, `open`, or `exit` |
| `pid` / `ppid` / `uid` / `comm` | process identity |
| `container_id` / `cgroup` | container boundary, when discoverable |
| `argv` / `exe` | command line and executable |
| `dest_ip` / `dest_port` / `proto` | populated for `connect` only |
| `path` | populated for `open` only, always absolute |
| `source` | `ebpf` or `proc` |
| `ts` | timezone-aware UTC timestamp |

Kind-specific constraints are enforced by Pydantic: connect events require a valid IP, a port in
1..65535, and a protocol; open events require an absolute path.

### /proc polling and hex decoding

`ProcCollector` scans the process table once per interval. For each PID it reads
`/proc/PID/stat` (using `rfind(")")` so a `comm` containing spaces or parentheses cannot
corrupt the parse), `/proc/PID/status` for the real UID, `/proc/PID/cgroup` for the 64-hex
container id, `/proc/PID/cmdline`, and the `/proc/PID/fd` symlinks.

Socket inodes found in `/proc/PID/fd` are joined against `/proc/net/tcp` and `/proc/net/tcp6`.
The kernel prints addresses in host byte order, so IPv4 is one little-endian 32-bit word and IPv6
is four little-endian 32-bit words:

```text
0100007F -> bytes 01 00 00 7F -> reversed -> 7F 00 00 01 -> 127.0.0.1
00000000000000000000000001000000 -> four words reversed -> ::1
```

Ports are four hex digits after the colon: `1F90` is 8080. The parser skips short or malformed
data rows instead of failing the whole table, because kernels and container runtimes vary in the
trailing socket fields they print.

Events are produced by diffing consecutive snapshots:

- PID appears -> `exec` (with argv and executable).
- PID disappears -> `exit`.
- A process owns a socket inode whose connection state is `ESTABLISHED`, `SYN_SENT`,
  `SYN_RECV`, or `CLOSE_WAIT`, and the (remote IP, port, state) tuple is new -> `connect`.
- A file descriptor points at a sensitive path and that path is new for the PID -> `open`.

Per-PID dedupe sets are pruned when a PID exits, so memory is bounded by the live process table.
One poll costs `O(P + F + T)` time for P processes, F file descriptors, and T socket rows,
with `O(P + S + F)` retained state for S seen sockets.

### eBPF backend

The optional tracer attaches to the `sys_enter_execve` and `sys_enter_openat` tracepoints and a
`tcp_connect` kprobe. Its perf record carries pid/ppid, uid, comm, a bounded copy of the execve
argv vector, the destination address and port, and `bpf_get_current_cgroup_id()`. Because that
helper returns a kernfs inode, userspace walks `/sys/fs/cgroup` at startup and refreshes that
inode-to-path map every `SENTINEL_CONTAINER_REFRESH_SECONDS`; `parse_container_id()` then yields
the same container id the /proc poller reports, including for containers created after startup.

The kernel timestamp is boot-monotonic, so it is not used as a wall clock: the collector stamps
events with its userspace clock, keeping `events_last_hour`, the dashboard timeline, and alert
ordering correct. bcc is imported defensively; constructing the tracer without it raises
`CollectorUnavailable`. In `auto` mode a BPF load failure (missing capabilities or kernel
headers) is logged and the monitor falls back to the /proc poller; explicitly selecting `ebpf`
fails loudly instead.

### Rule matching and severity scoring

Rules are validated twice: by the Pydantic schema on load and by the loader's duplicate-id and
version checks. A rule declares exactly one event kind and a conjunction of match predicates
(`comm_in`, `comm_matches`, argv predicates, container id/name/image globs, destination CIDRs
and ports, external-address check, path sets and globs, UID sets). Every populated predicate must
match. An allowlist entry is evaluated with the same semantics; if any entry matches, the event is
suppressed and counted in `engine.stats.allowlisted` rather than silently dropped.

Base scores come from the rule or from severity defaults (low 25, medium 50, high 75,
critical 95). The engine adds contextual modifiers and clamps:

```text
raw   = base + 10 * [uid == 0] + 10 * [destination is public] + 5 * [opened path is sensitive]
score = min(100, raw)

band(score) = low      when score < 40
              medium   when 40 <= score < 65
              high     when 65 <= score < 84
              critical when score >= 84

severity = max_by_rank(rule.severity, band(score))
```

A critical base rule cannot be downgraded by a low score, while a root-owned process can push a
high rule into the critical band. The score breakdown is stored on every alert so an analyst can
see which modifier fired.

Coalescing uses `rule.id + group key`, where the group key is the container id, the
container plus PID, or a global key. Repeated matches inside `window_seconds` update one alert
(its `count` and `last_seen`) and the database upserts by alert id, so SSE subscribers receive
updates to a single feed row instead of duplicates.

### Default rule pack

| Rule id | Kind | Severity | Detects |
| --- | --- | --- | --- |
| `interactive-shell-in-web` | exec | high | bash/sh/zsh spawned in a container named or imaged like a web tier |
| `package-manager-at-runtime` | exec | medium | apt, apk, pip, npm, gem, or cargo inside a live container |
| `unexpected-outbound-connection` | connect | high | public destination on a non-standard port |
| `sensitive-credential-read` | open | critical | shadow, passwd, sudoers, SSH, or AWS credential paths |
| `container-runtime-socket-access` | open | critical | Docker or containerd control sockets |

Rules live in `sentinel/rules/default_rules.yaml` and can be replaced with
`SENTINEL_RULES_PATH`. Both the YAML pack and the SQLite rule table are updated at startup;
existing enable/disable choices are preserved across restarts.

## Quickstart

Local, no root, using the /proc collector:

```bash
git clone https://github.com/Aria-Abbasi/container-syscall-sentinel.git
cd container-syscall-sentinel
make install                 # creates .venv, installs deps, and builds the dashboard
SENTINEL_COLLECTOR=proc make run
# dashboard:   http://127.0.0.1:8000
# openapi:     http://127.0.0.1:8000/api/docs
# health:      http://127.0.0.1:8000/api/health
```

Register a container label so name-based rules can resolve it, then push a synthetic event:

```bash
curl -s localhost:8000/api/containers \
  -H 'content-type: application/json' \
  -d '{"id":"9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a0","name":"web-frontend","image":"nginx:1.25"}'

curl -s localhost:8000/api/events \
  -H 'content-type: application/json' \
  -d '{"event_id":"demo-0001","kind":"exec","pid":101,"ppid":1,"uid":1000,"comm":"bash","argv":["bash","-i"],"container_id":"9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a0"}'
```

The response contains the fired alert. Open the dashboard, and the alert feed, process tree, and
rule inspector update live over SSE.

For the dashboard dev server with hot reload:

```bash
make web-dev        # http://127.0.0.1:5173, proxies /api to 127.0.0.1:8000
```

To use eBPF (Linux, root or CAP_BPF/CAP_PERFMON, bcc + kernel headers installed):

```bash
pip install -e ".[bpf]"
SENTINEL_COLLECTOR=ebpf sentinel serve
```

If bcc cannot load, `SENTINEL_COLLECTOR=auto` falls back to the /proc poller. Explicitly requesting
`ebpf` fails loudly instead of degrading silently.

## Configuration

Copy `.env.example` to `.env`. Every variable below is read by
`sentinel.config.Settings.from_env`.

| Variable | Default | Description |
| --- | --- | --- |
| `SENTINEL_DB_PATH` | `./sentinel.db` | SQLite file; parent directories are created |
| `SENTINEL_RULES_PATH` | empty | Optional YAML rule pack; empty uses the bundled pack |
| `SENTINEL_COLLECTOR` | `auto` | `auto`, `proc`, or `ebpf` |
| `SENTINEL_PROC_ROOT` | `/proc` | procfs root for the poller and process tree |
| `SENTINEL_POLL_INTERVAL` | `2.0` | Seconds between /proc polls |
| `SENTINEL_MONITOR_ENABLED` | `true` | Run the collector loop inside the API process |
| `SENTINEL_HOST` | `127.0.0.1` | API bind address |
| `SENTINEL_PORT` | `8000` | API bind port |
| `SENTINEL_LOG_LEVEL` | `INFO` | DEBUG, INFO, WARNING, ERROR, or CRITICAL |
| `SENTINEL_LOG_FORMAT` | `json` | `json` or `text` |
| `SENTINEL_SSE_HEARTBEAT_SECONDS` | `15` | Heartbeat comment interval for SSE |
| `SENTINEL_SSE_QUEUE_SIZE` | `256` | Frames buffered per subscriber before dropping the oldest |
| `SENTINEL_API_TOKEN` | empty | Optional bearer token (minimum 8 characters) for /api routes; sent as a header, never a query parameter |
| `SENTINEL_CORS_ORIGINS` | local Vite origins | Comma-separated schemeful origins |
| `SENTINEL_MAX_BATCH_EVENTS` | `500` | Maximum events accepted by the batch ingest endpoint |
| `SENTINEL_SENSITIVE_PATHS` | seven defaults | Extra absolute paths or globs treated as sensitive |
| `SENTINEL_WEB_DIST` | `./web/dist` | Built dashboard directory served at / |
| `SENTINEL_CONTAINER_REFRESH_SECONDS` | `30` | Registry refresh interval for rule name resolution |

Invalid values fail startup with a `ConfigError` naming the offending variable. Empty optional
values disable the feature rather than silently falling back.

## API

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/health` | Health, collector name, database ping, monitor counters |
| GET | `/api/version` | Service name and version |
| POST | `/api/events` | Validate, persist, and evaluate one event |
| POST | `/api/events/batch` | Ingest up to `SENTINEL_MAX_BATCH_EVENTS` events |
| GET | `/api/events` | Paginated events with kind and container filters |
| GET | `/api/alerts` | Paginated alerts with severity, rule, container, and score filters |
| GET | `/api/alerts/stream` | SSE: replay, live alerts, heartbeat comments |
| GET | `/api/alerts/{id}` | Alert detail |
| GET | `/api/rules` | Validated rule pack plus scoring configuration |
| PATCH | `/api/rules/{id}` | Enable or disable a rule and persist the choice |
| GET | `/api/containers` | Containers with alert counts |
| POST | `/api/containers` | Register or update container metadata |
| GET | `/api/stats` | Store, engine, and monitor statistics |
| GET | `/api/processes` | Snapshot for the live process tree |

Errors are structured:

```json
{"error": {"code": "validation_error", "message": "request validation failed",
           "details": {"errors": [{"location": "body", "message": "...", "type": "value_error"}]},
           "request_id": "..."}}
```

Ingest is idempotent on `event_id`: a replay returns `accepted: 0` and does not double-count
alert aggregates.

## Detection rules in YAML

```yaml
version: 1
scoring:
  low_max: 40
  medium_max: 65
  high_max: 84
  root_uid_bonus: 10
  external_destination_bonus: 10
  sensitive_path_bonus: 5
  max_score: 100
rules:
  - id: interactive-shell-in-web
    name: Interactive shell inside a web container
    description: A shell binary was executed inside a web container.
    kind: exec
    severity: high
    score: 72
    tags: [execution]
    match:
      comm_in: [bash, sh, dash, zsh]
      container_name_glob: ["*web*", "*api*"]
    allowlist:
      - container_name_glob: ["*-debug"]
    aggregation:
      group_by: container
      window_seconds: 120
```

Validation rejects unknown keys, empty predicates, invalid regexes, invalid CIDRs or ports,
duplicate ids, non-increasing score bands, and versions other than 1. Use the CLI to check a pack
before deploying it:

```bash
sentinel rules validate --file /etc/sentinel/rules.yaml
```

## Security considerations

- **Read-only telemetry.** The /proc collector only reads files and symlinks. The eBPF collector
  requires BPF privileges; run `SENTINEL_COLLECTOR=proc` if you cannot grant them.
- **Mount the runtime socket read-only and only when needed.** Reading
  `/var/run/docker.sock` is itself a host-takeover primitive; the default compose file mounts
  `/proc` read-only and does not mount the Docker socket.
- **Authentication is constant time, header only.** When `SENTINEL_API_TOKEN` is set, every
  non-public /api route compares the `Authorization: Bearer` value with
  `hmac.compare_digest`. Query-string tokens are rejected, so a credential can never appear in a
  URL, proxy log, or browser history. The dashboard stores the token in sessionStorage and sends
  it as a header; its SSE client uses `fetch` streaming, which supports headers. The token is
  kept in sessionStorage for the tab session only and is never written to disk.
- **No SQL string interpolation.** Every filter and lookup is a parameterized SQLite statement;
  the test suite feeds injection-shaped filter values and asserts zero rows and an intact table.
- **Strict input validation.** Pydantic models forbid extra fields, validate IP addresses and
  absolute paths, cap batch sizes, and bound list lengths, so malformed telemetry cannot become
  an unbounded write.
- **Secrets never reach logs.** The settings description redacts the token, structured request
  logging records method, path (without the query string), status, duration, and request id only,
  and uvicorn access logs are disabled by default so the raw request line is never emitted. A test
  asserts that no sentinel log line contains a configured token.
- **Bounded queues.** Each SSE subscriber gets a fixed-size queue; when a slow client falls behind,
  the oldest frame is dropped instead of growing memory without limit.
- **Least-privilege transport.** CORS origins are an explicit allowlist, the server binds to
  127.0.0.1 by default, and the dashboard is served from the same origin.

Known limitations are stated honestly: polling can miss a process that starts and exits between
two polls, `/proc/PID/fd` is unreadable for processes owned by other users unless the collector
runs as root, and container names are only known when the container was registered or discovered
from its cgroup id. eBPF closes the first gap; container registration and the refreshed cgroup map
close the second. Ingest idempotency uses an in-process lock plus the SQLite event-id constraint:
run a single uvicorn worker (the default) because SQLite is a single-writer store, and front
multiple workers with an external claim table if you need horizontal scaling.

## Performance trade-offs

| Decision | Cost | Benefit |
| --- | --- | --- |
| /proc polling every 2 s | O(P + F + T) syscalls and one scan loop | works unprivileged, no kernel headers |
| eBPF tracer | per-syscall map/ring-buffer overhead and BPF privileges | sees every call, including short-lived processes |
| SQLite WAL | one file, single writer | durable alerts without an external database |
| Alert coalescing | fewer, richer rows | bounded feed growth under sustained attacks |
| SSE heartbeat every 15 s | one tiny comment frame per client | proxies do not cut idle streams |
| Bounded SSE backlog | possible frame loss for slow clients | predictable memory per subscriber |
| Replay of the last 20 alerts | one small query per connection | a reconnecting dashboard is never empty |

The poll interval is the main knob: 0.5 s is responsive on a workstation, 5 s is safer on a busy
host, and the eBPF backend is preferable above roughly a thousand processes.

## Testing

The Python suite covers real /proc parsing (including hex decoding and malformed rows), the poller
diff and dedupe logic, every mandatory rule-engine scenario, SQLite migrations and concurrency,
REST validation and authentication, SSE heartbeat/replay/disconnect, the monitor pipeline, the CLI,
configuration, and structured logging. The dashboard suite covers SSE frame parsing, alert merging,
process-tree construction (including cycles), filtering, API error mapping, and component states.

```bash
# Python
/home/Aria/Documents/projects/.orchestration/venv/bin/python -m pytest -q

# TypeScript
cd web
npm run typecheck
npm run test
npm run build
cd ..

# Full structural + git audit
python /home/Aria/Documents/projects/.orchestration/verify_repo.py . \
  --window-start 2022-02-15 --window-end 2022-03-27
```

Latest local run: 173 pytest tests passed with zero skips and zero failures; 58 Vitest tests
passed; `tsc --noEmit` and `vite build` are clean. Beyond the happy paths, the suite exercises
concurrent duplicate ingest, transactional rollback when alert persistence fails, token-free logs,
eBPF argv/cgroup decoding with userspace timestamps, auto-mode fallback when a BPF load fails, and
an ephemeral uvicorn server for the SSE replay/live/heartbeat sequence.

## Repository layout

```text
container-syscall-sentinel/
├── sentinel/
│   ├── collector/          eBPF tracer, /proc parser, polling collector, factory
│   ├── rules/              Pydantic schema, YAML loader, streaming engine, default pack
│   ├── server/             FastAPI app, routes, SSE broker, monitor
│   ├── storage/            SQLite schema and thread-safe repository
│   ├── cli.py              serve, collect, rules validate, db init/stats
│   ├── config.py           environment parsing and validation
│   ├── events.py           normalized event and process models
│   ├── paths.py            sensitive path policy
│   └── logging_setup.py    structured JSON/text logging
├── tests/                  pytest suite with synthetic procfs fixtures
├── web/
│   ├── src/
│   │   ├── components/     alert feed, process tree, rule inspector, filters
│   │   ├── hooks/          SSE stream hook with reconnect and polling fallback
│   │   ├── lib/            API client, SSE parser, tree builder, alert helpers
│   │   └── test/           fixtures and jsdom setup
│   ├── package.json
│   └── vite.config.ts
├── docker-compose.yml
├── Dockerfile
├── Makefile
├── pyproject.toml
└── README.md
```

## License

MIT. Copyright (c) 2024 Aria Abbasi. See [LICENSE](LICENSE).

Built by Aria Abbasi. Contributions and new rule packs are welcome; keep rules declarative and
cover every new predicate with a test.

