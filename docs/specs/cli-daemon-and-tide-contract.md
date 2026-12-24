# CLI, Daemon, and TIDE Contract

*(Shipped `v0.1.0` baseline implemented under `EPIC-001`; dual-runtime `doctor` / `context` projection and 3-key `workspace_roots`-free `config.yaml` tracked under `EPIC-005`–`EPIC-007` in [`docs/roadmap/README.md`](../roadmap/README.md). See [`tide-and-aquarium-tobe.md`](tide-and-aquarium-tobe.md) for full `TIDE v1.0` schema definitions, `tide check` validator probes, and `tide-tree-sha256/v1` golden vectors.)*

`airlock` implements **`TIDE v1.0`** (`TIDE-CLI`, `TIDE-1A`, `TIDE-1B`, `clean`, `config`, and `0-MCP` discipline) alongside unified daemon lifecycle commands shared with `sorage`, `dolgorae`, `haepari`, and `haeryong`.

## Home Directory, Permissions, and Socket Path Budget

- **User-global home (`<AIRLOCK_HOME>`):** Resolves `AIRLOCK_HOME` first (when non-empty), then `${ROOT_KERNEL_HOME:-~/.root-kernel}/airlock`.
  - Created lazily with mode `0700` **only** by mutating commands (`airlock config init|reset`, `airlock daemon run|start|restart`). Read-only commands (`version`, `doctor`, `daemon status`, `config show`, `clean --dry-run`) NEVER create directories or files.
  - Every path segment inside `<AIRLOCK_HOME>` (`run`, `logs`, `config.yaml`, `airlock.sock`, `stepup.key`) is checked via `lstat` and rejected if symlinked or group/world-accessible (`mode & 0o077 != 0`).
- **UDS socket path:** `<AIRLOCK_HOME>/run/airlock.sock` (`mode 0600` inside `0700` `<AIRLOCK_HOME>/run`, ~`51` bytes on `/Users/<user>/.root-kernel/airlock/run/airlock.sock` — strictly `<= 103` UTF-8 bytes to fit macOS `sockaddr_un.sun_path` `104`-byte NUL-terminated buffer).
- **Daemon lock & metadata:** `<AIRLOCK_HOME>/run/airlock.lock` (`0600`, `flock(LOCK_EX|LOCK_NB)` held by the active daemon writing `{"pid":<int>,"instance_id":"<uuid>","started_at":"<rfc3339>"}`), `<AIRLOCK_HOME>/instance_id` (`0600`, stable UUIDv4 persisted across daemon restarts for `aquarium.describe/v1`), and `<AIRLOCK_HOME>/run/stepup.key` (`0600`, `32` CSPRNG bytes).

## Subcommand Grammar and Exit Codes (`TIDE-CLI`)

- **Option-position independence:** Flags (`--json`, `--contract`, `--dry-run`, `--all`, `--older-than <Nd>`) are accepted before or after subcommand arguments.
- **Exit code triplet:** `0` = command/probe succeeded (including `doctor` `"ready"`/`"degraded"` and `daemon status` when stopped or running); `1` = operational/health failure (`doctor` `"blocked"`, `daemon start` failure); `2` = invalid CLI usage, unsafe/overlong socket path, or existing config refusal on `config init` (`tide.error/v1` on `stdout` when `--json` or `--contract --json` is active, else `airlock: <message>\n` on `stderr`).
- **Native JSON envelope (`airlock.envelope/v1`):** Used by non-`TIDE` operational commands (`daemon status --json`, `daemon start|stop|restart --json`, `context --json`, `clean --json`, `config <show|init|reset> --json`):
  - Success: `{"schema":"airlock.envelope/v1","ok":true,"data":<object>,"request_id":"<id>"}`
  - Error: `{"schema":"airlock.envelope/v1","ok":false,"error":{"code":"<UPPER_SNAKE_CODE>","message":"<msg>","retryable":false},"request_id":"<id>"}`
  *(Note: Invalid CLI flags on `clean --json` / `version --contract --json` / `doctor --json` emit `tide.error/v1` with `error.code: "INVALID_USAGE"` and exit `2` so `tide check` validates uniform `TIDE-CLI` error handling.)*

### 1. `airlock version`

```bash
airlock version [--json | --contract --json]
airlock --version
```

- **Human (`airlock version` / `airlock --version`):** Exact 1-line `airlock v<semver>\n`.
- **Basic JSON (`airlock version --json`):** Exact bare SemVer `{"name":"airlock","version":"<semver>"}\n` (no leading `v`).
- **Static contract (`airlock version --contract --json`, `TIDE-1A`):** Succeeds under `zero-access` (`cwd=/tmp`, `chmod 0000` homes, zero filesystem reads/writes, zero network calls) and emits the 6-surface `tide.contract/v1` payload specified in [`tide-and-aquarium-tobe.md`](tide-and-aquarium-tobe.md#31-tidecontractv1-airlock-version---contract---json):
  - `surfaces.doctor`: `{"supported": true, "target_kind": "none", "target_flag": null}`
  - `surfaces.receipt`: `{"supported": false}` *(no extra keys)*
  - `surfaces.mcp`: `{"supported": false}` *(no extra keys)*
  - `surfaces.service`: `{"supported": true, "transport": "uds"}`
  - `surfaces.clean`: `{"supported": true, "scopes": ["global"]}`
  - `surfaces.config`: `{"supported": true}`
  - `--contract` without `--json` exits `2` with empty `stdout` and `airlock: --contract requires --json\n` on `stderr`.

### 2. `airlock doctor`

```bash
airlock doctor [--json | --contract --json]
```

- **Human (`airlock doctor`):**
  ```text
  airlock v<semver> — <ready|degraded|blocked> (service: <running|stopped>)
  [pass|warn|fail] <check.id>: <check.summary>
    fix: <remediation>
  ```
- **JSON (`--json` and `--contract --json`, `TIDE-1B`):** Emits `tide.doctor/v1` (`target: {"kind": "none", "root": null}`, `service_state: "running" | "stopped"`). Passing `-C` or `--target` is rejected with `INVALID_USAGE` (exit `2`).
- **Read-only & stopped-service guarantee:** Never creates directories/files. When the daemon is stopped in a clean or non-existent `<AIRLOCK_HOME>`, `service_state` is `"stopped"`, `status` is `"ready"`, and exit code is `0`. `herdr.cli_probe` inspects both `herdr` (`AIRLOCK_HERDR_BIN`, `herdr-tui`) and `hc` (`AIRLOCK_HC_BIN`, `herdr-core`) non-invasively (`pass` whenever at least one runtime binary is available or when `service_state == "stopped"`, warning only if the daemon is actively `running` with neither `herdr` nor `hc` reachable on `PATH`).

### 3. `airlock daemon`

```bash
airlock daemon <run | start | stop | restart | status> [--json]
```

- **`daemon run`:** Acquires `flock(LOCK_EX|LOCK_NB)` on `<AIRLOCK_HOME>/run/airlock.lock`, strips inherited `AQUARIUM_CONTEXT` from its process environment (`Gul D13`), ensures `<AIRLOCK_HOME>/instance_id` and `<AIRLOCK_HOME>/run/stepup.key` (`0600`, `32` bytes), unlinks any stale `airlock.sock` after lock acquisition, binds `<AIRLOCK_HOME>/run/airlock.sock` (`0600`), serves Gul `I1`/`I3` HTTP/1.1 + NDJSON streams across `herdr-tui` and `herdr-core` in the foreground, and drains cleanly on `SIGINT`/`SIGTERM` without touching any `herdr` / `hc` processes.
- **`daemon start`:** Idempotent background launch (`exit 0` if already healthy and responsive on `GET /aquarium/v1/describe`; otherwise spawns detached `airlock daemon run` writing daemon stderr logs to `<AIRLOCK_HOME>/logs/daemon.log` `0600` and polls UDS readiness up to `3s`).
- **`daemon stop`:** Idempotent graceful stop (`exit 0` if already stopped; sends `SIGTERM` to lock-verified same-UID `airlock` PID, waits for lock release and socket unlink, never signaling `herdr` / `hc`).
- **`daemon restart`:** Runs `daemon stop` followed by `daemon start`.
- **`daemon status [--json]`:** Read-only probe (`airlock daemon: <running|stopped> (socket: <path>[, pid: <pid>])`, `exit 0` in both `running` and `stopped` states; `--json` emits `airlock.envelope/v1` with `data: {"service_state": "running"|"stopped", "socket_path": "...", "pid": <int|null>, "instance_id": "<uuid>|null"}`).

### 4. `airlock context`, `airlock config`, and `airlock clean`

- **`airlock context [--json]`:** Queries the running UDS daemon (or non-invasively queries live `herdr-tui` and `herdr-core` sessions directly if the daemon is stopped, plus optional caller `AQUARIUM_CONTEXT` JSON `{"v":1,"refs":[...]}`) and returns all discovered `herdr` panes with canonical `<runtime>:<session>:...` `pane_id`, `runtime`, `session_id`, `workspace_id`, `OSC 7501` status, and `I5` `context_refs[]` (with zero `workspace_roots` pre-registration required).
- **`airlock config <show | init | reset [--yes | --dry-run]> [--json]`:**
  - `show`: Read-only; prints effective 3-key config (`scrollback_lines`, `remote_terminal_enabled`, `audit_retention_days` from `<AIRLOCK_HOME>/config.yaml` merged over built-in defaults, naming the resolved config file path) without creating `<AIRLOCK_HOME>`.
  - `init`: Creates `<AIRLOCK_HOME>` (`0700`) and `<AIRLOCK_HOME>/config.yaml` (`0600`) with commented defaults; exits `2` if `config.yaml` already exists.
  - `reset`: Refuses (`exit 2`) without `--yes` (unless `--dry-run` is passed, which previews with zero writes and exits `0`); `reset --yes` atomically resets `<AIRLOCK_HOME>/config.yaml` (`0600`) to defaults.
- **`airlock clean (--older-than <Nd> | --all) [--dry-run] [--json]`:**
  - Rejects `-C` / `--target` (exit `2`, global-only scope), requires mutually exclusive `--older-than <Nd>` (`^[1-9][0-9]*d$`) or `--all`, preserves `<AIRLOCK_HOME>/config.yaml` and active daemon files, and prunes matching takeover audit logs and dead socket/temp files (`data: {"scope":"global","dry_run":bool,"deleted_count":int,"preserved_config":true}`).
