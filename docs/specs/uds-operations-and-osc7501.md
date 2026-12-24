# UDS Operations, Dual-Runtime `herdr` Adapters, and `OSC 7501` / `I5` Relay

*(Shipped `v0.1.0` baseline implemented under `EPIC-002`–`EPIC-003`; dual-runtime `herdr-tui` + `herdr-core` discovery, `workspace_roots` removal, `hc 0.1.23+` live compatibility, `workspaces.list`, and user `pane.create` tracked under `EPIC-005`–`EPIC-007` in [`docs/roadmap/README.md`](../roadmap/README.md).)*

`airlock` exposes a Mac-local HTTP/1.1 + NDJSON Unix domain socket server at `<AIRLOCK_HOME>/run/airlock.sock` (`mode 0600`) conforming to **Gul `Aquarium Interface Set v1` (`Rev 1.7.0`, `I1`, `I2`, `I3`, `I5`)** and `D53` (zero external TCP/WebSocket ports, independent of `tether`).

## 1. UDS Transport, `LOCAL_PEERCRED`, and Independent Daemon Boundary (`Gul I1 §3.1`)

1. **Socket & parent permissions:** `<AIRLOCK_HOME>` (`0700`), `<AIRLOCK_HOME>/run` (`0700`), `<AIRLOCK_HOME>/run/airlock.sock` (`0600`, length `<= 103` bytes).
2. **Kernel peer-UID verification (`peer_check: "uid"`):** On every accepted `net.UnixConn`, inspect raw file descriptor credentials via macOS `unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)`. Refuse and close immediately if `cred.Version != unix.XUCRED_VERSION` or `uint32(cred.Uid) != uint32(os.Geteuid())`.
3. **UDS `Host` header acceptance:** Accept `Host: localhost` (the standard HTTP/1.1 header sent by Go and `curl --unix-socket` clients over UDS); never apply a TCP port-bound `Host` allowlist.
4. **Independent daemon boundary (`airlock` vs. `tether`):** `airlock` serves human Cockpit operations exclusively (`Aquarium-Actor: user`, `stepup.key` HMAC required on every mutation) and never hosts agent-delegated `open`/`close` ownership ledgers. `tether` operates independently against `herdr`/`hc` and may optionally issue an unauthenticated read-only `GET /api/v1/panes/{pane_id}` check when `airlock.sock` is present to honor `takeover.locked == true`.

## 2. Normative Gul `I1` & `I3` Discovery Payloads

### 2.1 `GET /aquarium/v1/describe` (`aquarium.describe/v1`, `Gul §3.2`)

*(Returns raw `aquarium.describe/v1` JSON directly at the root — NOT wrapped in `airlock.envelope/v1`.)*

```json
{
  "schema": "aquarium.describe/v1",
  "tool": "airlock",
  "tool_version": "v0.2.0",
  "instance_id": "<persisted-uuid-from-airlock-home>",
  "peer_check": "uid",
  "api": [
    {
      "base": "/api/v1",
      "contract": "json-schema-2020-12",
      "digest": "sha256:<64-lowercase-hex-aqcb-digest>",
      "envelope": "airlock.envelope/v1"
    }
  ],
  "manifest": "/aquarium/v1/operations",
  "events": [
    {
      "mode": "ndjson",
      "scope": "resource",
      "operation": "pane.watch"
    }
  ],
  "required_headers": [],
  "capabilities": [
    "terminal-bridge",
    "herdr-dual-runtime",
    "osc-7501",
    "context-refs"
  ],
  "content_origins": []
}
```

- **Contract Bundle Digest Framing (`Gul §9.1`, `AQCB` Magic `41 51 43 42 01`):**
  - Single-file schema contract: `sha256:<lowercase-hex>` over raw entrypoint bytes (official golden vector: `{}` -> `sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a`).
  - Multi-file schema bundle: `0x41 0x51 0x43 0x42 0x01 || uint64_be(len(entry_path)) || entry_path || uint64_be(file_count)` followed by bytewise-sorted files `uint64_be(len(path)) || path || uint64_be(len(body)) || body` (official golden vector: entry `"a"` = `{"$ref":"b"}` and `"b"` = `{}` -> `sha256:c66d071d7daa6365409cf185405b8fe39b8abe8e87ce904cd3e470ef543dd01e`).

### 2.2 `GET /aquarium/v1/operations` (`aquarium.operation-manifest/v1`, `Gul §5.1–§5.4`)

- **Closed vocabularies (strictly enforced by Gul's manifest loader):**
  - `operations[].class`: `"read" | "read_with_effect" | "action" | "destructive" | "admin_config" | "local_only"` *(never invent `"stream_read"` or `"interactive_takeover"` — streaming reads use `"class": "read", "blocking": true, "response": "stream"`, and takeover/pane-creation mutations use `"class": "action"`)*.
  - `operations[].idempotency` (required on `read_with_effect`, `action`, `destructive`, `admin_config`): `"none" | "natural" | "key-optional" | "key-required" | "key-replay-only"`.
  - `errors[].action_class` (closed 11-value enum): `"empty" | "retry" | "refresh" | "reconcile" | "fix_request" | "denied" | "unavailable" | "target_missing" | "target_incompatible" | "incompatible" | "operator_repair"`.

```json
{
  "schema": "aquarium.operation-manifest/v1",
  "tool": "airlock",
  "api": "/api/v1",
  "operations": [
    {
      "id": "sessions.list",
      "method": "GET",
      "path": "/sessions",
      "class": "read",
      "remote": false,
      "actor": "user"
    },
    {
      "id": "workspaces.list",
      "method": "GET",
      "path": "/workspaces",
      "class": "read",
      "remote": false,
      "actor": "user"
    },
    {
      "id": "panes.list",
      "method": "GET",
      "path": "/panes",
      "class": "read",
      "remote": false,
      "actor": "user"
    },
    {
      "id": "pane.create",
      "method": "POST",
      "path": "/panes",
      "class": "action",
      "remote": false,
      "actor": "user",
      "idempotency": "none",
      "preconditions": [
        {"in": "body", "name": "session_id"},
        {"in": "body", "name": "stepup_token"}
      ]
    },
    {
      "id": "pane.status",
      "method": "GET",
      "path": "/panes/{pane_id}",
      "class": "read",
      "remote": false,
      "actor": "user"
    },
    {
      "id": "pane.watch",
      "method": "GET",
      "path": "/panes/{pane_id}/watch",
      "class": "read",
      "blocking": true,
      "response": "stream",
      "remote": false,
      "actor": "user"
    },
    {
      "id": "pane.takeover.acquire",
      "method": "POST",
      "path": "/panes/{pane_id}/takeover",
      "class": "action",
      "remote": false,
      "actor": "user",
      "idempotency": "key-optional",
      "preconditions": [
        {"in": "body", "name": "pane_generation"},
        {"in": "body", "name": "stepup_token"}
      ]
    },
    {
      "id": "pane.takeover.release",
      "method": "DELETE",
      "path": "/panes/{pane_id}/takeover",
      "class": "action",
      "remote": false,
      "actor": "user",
      "idempotency": "natural"
    },
    {
      "id": "pane.input",
      "method": "POST",
      "path": "/panes/{pane_id}/input",
      "class": "action",
      "remote": false,
      "actor": "user",
      "idempotency": "none",
      "preconditions": [
        {"in": "body", "name": "lease_id"},
        {"in": "body", "name": "stepup_token"}
      ]
    },
    {
      "id": "pane.resize",
      "method": "POST",
      "path": "/panes/{pane_id}/resize",
      "class": "action",
      "remote": false,
      "actor": "user",
      "idempotency": "natural",
      "preconditions": [
        {"in": "body", "name": "lease_id"},
        {"in": "body", "name": "stepup_token"}
      ]
    },
    {
      "id": "service.reload",
      "method": "POST",
      "path": "/service/reload",
      "class": "admin_config",
      "remote": false,
      "actor": "user",
      "idempotency": "natural"
    }
  ],
  "errors": [
    {"code": "HERDR_UNAVAILABLE", "http_status": 503, "action_class": "unavailable", "retryable": false},
    {"code": "PANE_NOT_FOUND", "http_status": 404, "action_class": "target_missing", "retryable": false},
    {"code": "SESSION_NOT_FOUND", "http_status": 404, "action_class": "target_missing", "retryable": false},
    {"code": "WORKSPACE_NOT_FOUND", "http_status": 404, "action_class": "target_missing", "retryable": false},
    {"code": "TARGET_INCOMPATIBLE", "http_status": 422, "action_class": "target_incompatible", "retryable": false},
    {"code": "PANE_GENERATION_MISMATCH", "http_status": 409, "action_class": "refresh", "retryable": false},
    {"code": "TAKEOVER_LOCKED", "http_status": 409, "action_class": "denied", "retryable": false},
    {"code": "STEPUP_REQUIRED", "http_status": 403, "action_class": "denied", "retryable": false},
    {"code": "STEPUP_EXPIRED", "http_status": 403, "action_class": "refresh", "retryable": false},
    {"code": "REMOTE_TERMINAL_DISABLED", "http_status": 403, "action_class": "denied", "retryable": false},
    {"code": "INVALID_REQUEST", "http_status": 400, "action_class": "fix_request", "retryable": false}
  ]
}
```

## 3. `I2` `Aquarium-*` Request Headers (`Gul §4.1–§4.2`)

- Validate optional single-valued headers when present:
  - `Aquarium-Request-Id`: `^[A-Za-z0-9_-]{16,64}$` (echoed as `request_id` in `airlock.envelope/v1`; generate a fresh local ID when absent).
  - `Aquarium-Origin`: `"local"` or `"remote"`. Reject duplicate or malformed `Aquarium-Origin` headers with `400 INVALID_REQUEST`. When `Aquarium-Origin: remote` is supplied and `remote_terminal_enabled == false` (the default), reject with `403 REMOTE_TERMINAL_DISABLED` (`service.reload` is `remote: false` unconditionally even if `remote_terminal_enabled` is toggled on).
  - `Aquarium-Principal-Ref`: `^[a-z][a-z0-9-]{0,31}:[A-Za-z0-9_-]{16,128}$` (must match `stepup_token` `principal_ref` on takeover and `pane.create` calls when present).
  - `Aquarium-Auth-Strength` (`session | step-up`), `Aquarium-Step-Up-At` (`YYYY-MM-DDTHH:MM:SSZ`), `Aquarium-Actor` (`user` ONLY — any other value such as `agent` is rejected with `400 INVALID_REQUEST`), `Aquarium-Actor-Via` (`gul` ONLY), `Aquarium-Passive-Read` (`1`, valid only on `GET`/`HEAD` `read`), and `Aquarium-Context` (comma-separated `I5` refs, `<= 16` items, `<= 4,096` B).
- **Advisory boundary:** `Aquarium-Auth-Strength: step-up` alone is NEVER accepted as write authorization; `airlock` always verifies the cryptographic `stepup_token` signed with `<AIRLOCK_HOME>/run/stepup.key` ([`stepup-and-takeover-security.md`](stepup-and-takeover-security.md)).

## 4. Canonical Multi-Runtime Addressing, `/api/v1/*` Payloads, and `pane.watch` NDJSON Framing

### 4.1 Canonical Session, Workspace, and Pane Identifiers (`EPIC-005`)

Because multiple `herdr-tui` named sessions (e.g., `rk-aquarium` and `rk-product`) independently assign identical local IDs (`w1`, `w1:t1`, `w1:p1`) and both `herdr-tui` and `herdr-core` can own a session named `default`, `airlock` qualifies all identifiers by runtime and session (`^[A-Za-z0-9._:-]{1,128}$`, never starting with `-` or containing `/`):

| Entity | `herdr-tui` (`runtime: "herdr-tui"`) | `herdr-core` (`runtime: "herdr-core"`) |
| --- | --- | --- |
| `session_id` | `tui:<session_name>` (e.g., `tui:rk-aquarium`, `tui:rk-product`) | `core:<session_name>` (e.g., `core:default`) |
| `workspace_id` | `tui:<session_name>:<ws_id>` (e.g., `tui:rk-aquarium:w1`) | `core:<session_name>:ws_<12hex>` (derived from canonical Git repo root or `cwd`) |
| `tab_id` | `tui:<session_name>:<tab_id>` (e.g., `tui:rk-aquarium:w1:t1`) | `null` (`herdr-core` has no tab layer) |
| `pane_id` | `tui:<session_name>:<pane_id>` (e.g., `tui:rk-aquarium:w1:p1` — note local `herdr` `pane_id` already embeds `w1:p1`) | `core:<session_name>:<addr>` (e.g., `core:default:t3`; legacy bare `<addr>` resolves to `core:default:<addr>` on read/lookup when unambiguous) |

### 4.2 `/api/v1/*` Request / Response Payloads

All `/api/v1/*` non-stream endpoints return `Content-Type: application/json` wrapped in `airlock.envelope/v1`:

1. **`GET /api/v1/sessions` (`sessions.list`, optional `?runtime=<herdr-tui|herdr-core>`):**
   Enumerates all live sessions across active `herdr-tui` and `herdr-core` servers (`503 HERDR_UNAVAILABLE` only when neither runtime is reachable):
   ```json
   {
     "sessions": [
       {
         "session_id": "tui:rk-aquarium",
         "session_name": "rk-aquarium",
         "runtime": "herdr-tui",
         "version": "0.9.5",
         "pid": 41200,
         "workspace_count": 3,
         "pane_count": 7
       },
       {
         "session_id": "tui:rk-product",
         "session_name": "rk-product",
         "runtime": "herdr-tui",
         "version": "0.9.5",
         "pid": 41288,
         "workspace_count": 2,
         "pane_count": 4
       },
       {
         "session_id": "core:default",
         "session_name": "default",
         "runtime": "herdr-core",
         "version": "0.1.23",
         "pid": 12345,
         "workspace_count": 2,
         "pane_count": 3
       }
     ]
   }
   ```
2. **`GET /api/v1/workspaces` (`workspaces.list`, optional `?runtime=<herdr-tui|herdr-core>&session_id=<session_id>`):**
   Projects native `herdr-tui` `WorkspaceInfo` entries (including `worktree` repository mapping and `tabs[]`) alongside `herdr-core` project-directory workspace groupings:
   ```json
   {
     "workspaces": [
       {
         "workspace_id": "tui:rk-aquarium:w1",
         "local_workspace_id": "w1",
         "session_id": "tui:rk-aquarium",
         "runtime": "herdr-tui",
         "name": "airlock",
         "cwd": "/Volumes/RootKernel/RootKernel/aquarium-tools/airlock",
         "repo_root": "/Volumes/RootKernel/RootKernel/aquarium-tools/airlock",
         "is_linked_worktree": false,
         "pane_count": 2,
         "tabs": [
           {"tab_id": "tui:rk-aquarium:w1:t1", "local_tab_id": "w1:t1", "name": "main", "focused": true, "pane_count": 2}
         ],
         "context_refs": [
           "aq:git:repo:<sha256_hex>",
           "aq:git:worktree:<sha256_hex>"
         ]
       }
     ]
   }
   ```
3. **`GET /api/v1/panes` (`panes.list`, optional `?runtime=<...>&session_id=<...>&workspace_id=<...>&context_ref=<aq:...>&state=<blocked|...>`):**
   `data: {"panes": [<PaneSummary>, ...]}` where each `PaneSummary` contains zero raw terminal output bytes:
   ```json
   {
     "pane_id": "tui:rk-aquarium:w1:p1",
     "local_pane_id": "w1:p1",
     "runtime": "herdr-tui",
     "session_id": "tui:rk-aquarium",
     "workspace_id": "tui:rk-aquarium:w1",
     "tab_id": "tui:rk-aquarium:w1:t1",
     "pane_generation": 1,
     "name": "worker-1",
     "cwd": "/Users/example/src/project",
     "lifecycle": "live",
     "osc7501": {
       "state": "blocked",
       "kind": "permission",
       "app": "claude",
       "msg": "awaiting approval",
       "updated_at": "2026-12-25T00:00:00Z"
     },
     "context_refs": [
       "aq:git:repo:def1d916fe498a7319bc673ab7ab69b8e31e6404cdaa56222bd5ea613a920ac4",
       "aq:git:worktree:af0505fdc612ecfe26f0a012a3955d641b8851a8f20eec2173e04537937331b1"
     ],
     "takeover": {
       "locked": false,
       "lease_id": null,
       "expires_at": null
     }
   }
   ```
4. **`POST /api/v1/panes` (`pane.create`, `EPIC-007`):**
   Opens a new non-focused pane in the selected `session_id` (and optional `workspace_id` / `target_pane_id`) after verifying a one-time `stepup_token` bound 1:1 to `operation: "pane.create"` and `(session_id, workspace_id, target_pane_id, mode, cwd, command)` ([`stepup-and-takeover-security.md`](stepup-and-takeover-security.md#22-new-pane-creation-claims-operation-panecreate-epic-007)):
   - Request JSON (`additionalProperties: false`):
     ```json
     {
       "session_id": "tui:rk-aquarium",
       "workspace_id": "tui:rk-aquarium:w1",
       "target_pane_id": "tui:rk-aquarium:w1:p1",
       "mode": "split-right",
       "cwd": "",
       "name": "shell-2",
       "command": [],
       "stepup_token": "v1...."
     }
     ```
   - `mode` values:
     - On `herdr-tui`: `"split-right"` (default when `mode` is omitted/`""`), `"split-down"`, `"new-tab"`, or `"new-workspace"`. Always invokes `herdr --session <session_name>` with `--no-focus` so the operator's active TUI cursor is preserved.
     - On `herdr-core`: `"background"` (default when `mode` is omitted/`""`; layout modes `"split-*"` / `"new-tab"` / `"new-workspace"` return `422 TARGET_INCOMPATIBLE`). Invokes `hc run --json --bg --outlive-parent --no-parent --cwd <resolved_cwd> [--name <name>] [-- <command...>]` so restarting `airlock` never terminates the created terminal.
   - Step-up target binding & `cwd` inheritance rules:
     - `VerifyCreate` requires exact equality between the signed `stepup_token` claims and `(session_id, workspace_id, target_pane_id, normalized_mode, cwd, command)` (`403 STEPUP_REQUIRED` on any mismatch or replayed `nonce`).
     - When `cwd` is `""`, at least one inheritance anchor (`target_pane_id` or `workspace_id`) is required (`400 INVALID_REQUEST` if both are `""`); `airlock` verifies the anchor exists inside `session_id` (`404 PANE_NOT_FOUND` / `404 WORKSPACE_NOT_FOUND`, `400 INVALID_REQUEST` if `target_pane_id` does not belong to `workspace_id`) and resolves `target_pane_id`'s canonical `foreground_cwd`/`cwd` (first) or `workspace_id`'s canonical `checkout_path`/`repo_root` (second). Both explicit (`filepath.IsAbs(cwd)`) and inherited directories must resolve via `filepath.EvalSymlinks` + `os.Stat` to an existing directory (`400 INVALID_REQUEST` otherwise) before spawning.
   - Idempotency & lost-response recovery (`idempotency: "none"`, `Gul §5.3`):
     - `airlock` maintains no durable `Idempotency-Key` store for `pane.create`. Callers (`Gul`) MUST NOT automatically retry `POST /api/v1/panes` if a UDS response is lost or times out; instead, callers reconcile actual state by re-querying `GET /api/v1/sessions` and `GET /api/v1/panes` (`sessions.list` / `panes.list`).
   - Response (`200 OK`, `airlock.envelope/v1`): `data: {"pane": <PaneSummary>}`.
5. **`GET /api/v1/panes/{pane_id}` (`pane.status`):** Returns `data: {"pane": <PaneSummary>}` (or `404 PANE_NOT_FOUND` if absent). Also serves as the zero-auth local read-only endpoint for `tether`'s optional `takeover.locked` advisory check.
6. **`GET /api/v1/panes/{pane_id}/watch?tail_lines=200` (`pane.watch`):**
   - `Content-Type: application/x-ndjson`, read-only (`GET` body ignored; zero input capability).
   - Emits initial bounded scrollback snapshot (`<= scrollback_lines`, default `500`), followed by live delta frames and `15s` keepalive frames (`\n`-delimited compact JSON):
     - `{"type":"snapshot","seq":1,"pane_id":"tui:rk-aquarium:w1:p1","pane_generation":1,"lines":["..."],"osc7501":{...},"ts":"2026-12-25T00:00:00Z"}`
     - `{"type":"output","seq":2,"pane_id":"tui:rk-aquarium:w1:p1","pane_generation":1,"chunk":"...","ts":"2026-12-25T00:00:01Z"}`
     - `{"type":"status","seq":3,"pane_id":"tui:rk-aquarium:w1:p1","pane_generation":1,"osc7501":{...},"takeover":{...},"ts":"2026-12-25T00:00:02Z"}`
     - `{"type":"keepalive","seq":4,"ts":"2026-12-25T00:00:15Z"}`
7. **Takeover & Admin Mutations (`POST /api/v1/panes/{pane_id}/takeover`, `DELETE /api/v1/panes/{pane_id}/takeover`, `POST /api/v1/panes/{pane_id}/input`, `POST /api/v1/panes/{pane_id}/resize`, `POST /api/v1/service/reload`):** Defined in [`stepup-and-takeover-security.md`](stepup-and-takeover-security.md).

## 5. Dual-Runtime `herdr-tui` & `herdr-core` (`hc`) Adapters & `OSC 7501` / `I5` Grammar

### 5.1 Native `herdr` Project Mapping (Zero `workspace_roots` Duplication, `EPIC-005`)

- `airlock` bridges **all** live sessions, workspaces, and panes managed by the user's running `herdr-tui` (`herdr`) and `herdr-core` (`hc`) servers without requiring duplicate path registration in `<AIRLOCK_HOME>/config.yaml` (`workspace_roots` removed).
- Arbitrary non-`herdr` macOS shells (`Terminal.app`, `iTerm2`, raw SSH daemons) remain outside `herdr`/`hc` and are never reachable through `airlock`.
- Neither adapter ever auto-starts a stopped `herdr` / `hc` server on read probes, and neither adapter ever executes destructive lifecycle commands (`herdr server stop`, `herdr session stop|delete`, `herdr workspace|pane close`, `hc server start|stop|restart`, `hc kill`, `hc rm`). Every subprocess invocation strips inherited `AQUARIUM_CONTEXT` (`Gul D13`).

### 5.2 `herdr-tui` (`herdr 0.9.5+`, Protocol 22) Adapter (`EPIC-006`)

- **Binary & session discovery:** Resolve `AIRLOCK_HERDR_BIN` (test seam) or `herdr` on `PATH`. Discover running named sessions (such as `rk-aquarium`, `rk-product`) via `herdr session list --json` and `herdr --session <name> status server --json`.
- **Hierarchy & `worktree` snapshot:** Query `herdr --session <name> api snapshot` to obtain `SessionSnapshot` (`workspaces[]`, `tabs[]`, `panes[]`, `agents[]`, `layouts[]`):
  - Resolve effective pane working directory from `PaneInfo.foreground_cwd` when non-empty, else `PaneInfo.cwd`, else enclosing `WorkspaceInfo.worktree.checkout_path` / `repo_root`.
  - Project `AgentInfo` / `PaneInfo.agent_status` (`idle`, `working`, `blocked`, `done`, `unknown`) and `PaneInfo.agent` (`claude`, `codex`, `agy`, ...) into `osc7501`, refined by any newer `OSC 7501` escape sequence observed in `pane read`.
  - Derive deterministic `pane_generation` (`uint64 >= 1`) over `"tui\x00" + session_name + "\x00" + local_pane_id + "\x00" + agent_session_key` (closed TUI `pane_id`s are never reused by `herdr 0.9.5+`).
- **Scrollback, input, and resize:**
  - Snapshot/watch reads invoke `herdr --session <name> pane read <local_pane_id> --source recent-unwrapped --lines <N>`.
  - Under an active takeover lease, `pane.input` translates logical control/navigation key sequences (`\x1b` -> `esc`, `\x03` -> `ctrl+c`, `\r`/`\n` -> `enter`, `\t` -> `tab`, `\x7f` -> `backspace`, ANSI cursor arrows -> `up`/`down`/`left`/`right`) into `herdr --session <name> pane send-keys <local_pane_id> <key...>` and sends literal UTF-8 text via `herdr --session <name> pane send-text <local_pane_id> <text>` (never injecting an unrequested trailing `Enter`).
  - `pane.resize` invokes `herdr --session <name> terminal session control --takeover --cols <C> --rows <R> <local_pane_id>` when streaming takeover is supported, or returns `422 TARGET_INCOMPATIBLE` when constrained by TUI split geometry.

### 5.3 `herdr-core` (`hc 0.1.23+`) Adapter (`EPIC-002` & `EPIC-005`)

- **Binary & session discovery:** Resolve `AIRLOCK_HC_BIN` (test seam) or `hc` on `PATH` (respecting `HC_SOCKET` / `HC_SESSION`, defaulting to session `"default"`).
  - `hc server status --json` -> `{"running": true, "core": {"id": "<core-id>", "pid": 12345, "version": "0.1.23"}}`.
  - `hc ls --json` / `hc get <address> --json` -> terminal entries (`address`, `name`, `state`, `created_ms`, `cwd`, `foreground.cwd` on `hc get`, `pid`, `program_started_ms`, `status`, `labels`). Always prefer `foreground.cwd` when present over launch `cwd` so directory changes update workspace grouping and `aq:git:{repo,worktree}` refs.
- **Deterministic `pane_generation` fencing (`uint64 >= 1`):** `FNV-1a64("core\x00" + core.id + "\x00" + address + "\x00" + created_ms + "\x00" + program_started_ms) & 0x7fffffffffffffff | 1`.
- **`hc 0.1.23+` takeover input & resize reconciliation (`TASK-014`):**
  - Because `hc send <addr> <text>` always appends `Enter` and rejects writes to `blocked` terminals unless `--force` is supplied, `ExecClient.SendInput` routes control/navigation keystrokes (`esc`, `ctrl+c`, `enter`, `tab`, `backspace`, `up`, `down`, `left`, `right`, single keys without trailing newline) through `hc keys <addr> <keys...>` and routes newline-submitted text lines through `hc send --force <addr> <line>` so human takeover can answer `blocked` approval/question dialogs reliably.
  - Because `hc 0.1.23` ships no `hc resize` CLI subcommand, `POST /api/v1/panes/{pane_id}/resize` on `core:*` panes returns `422 TARGET_INCOMPATIBLE` (`action_class: "target_incompatible"`, `retryable: false`) rather than invoking a non-existent CLI command.

### 5.4 `OSC 7501` Escape Grammar

Inside PTY output streams (or pre-parsed via `herdr` `agent_status` / `hc` `status`), `OSC 7501` sequences follow:

```text
ESC ] 7501 ; <key>=<val>[:<key>=<val>...] ST
```

- Framing bytes: `ESC ]` = `0x1b 0x5d`; `ST` = `ESC \` (`0x1b 0x5c`) or `BEL` (`0x07`).
- Keys (`:`-delimited):
  - `state`: `"idle" | "working" | "blocked" | "done" | "error" | "clear"` (`"clear"` or missing/unreported maps to `"unknown"` in `osc7501.state`).
  - Optional metadata (`<= 128` UTF-8 bytes each, control chars stripped): `app` (`claude`, `codex`, `gemini`, ...), `kind` (`permission`, `question`, ...), `id`, `msg`.
- Example sequence: `\x1b]7501;state=blocked:kind=permission:app=claude\x1b\\`.

### 5.5 `I5` `context_refs` Grammar and Official Project-Ref Test Vectors (`Gul §7.1–§7.5`)

- **Canonical ref regex:** `^aq:[a-z][a-z0-9]{0,31}:[a-z][a-z0-9-]{0,31}:[A-Za-z0-9][A-Za-z0-9._-]{0,186}$` (`<= 256` ASCII bytes per ref, max `16` deduplicated refs per pane). Drop malformed refs without failing pane discovery.
- **Git project & worktree ref derivation (`Gul §7.3`):** From `WorkspaceInfo.worktree` (`repo_root`, `checkout_path`) or a pane's effective canonical `cwd`, resolve C-library `realpath(3)` (preserving macOS APFS on-disk letter casing) of `git -C <cwd> rev-parse --path-format=absolute --git-common-dir` -> `aq:git:repo:<sha256_hex(C)>` and `--show-toplevel` -> `aq:git:worktree:<sha256_hex(C)>` (cached per canonical directory path).
- **Official Gul `Rev 1.7.0` §7.3 test vectors (must be asserted in unit tests):**
  - `C = "/Users/example/src/project/.git"` -> `aq:git:repo:def1d916fe498a7319bc673ab7ab69b8e31e6404cdaa56222bd5ea613a920ac4`
  - `C = "/Users/example/src/project"` -> `aq:git:worktree:af0505fdc612ecfe26f0a012a3955d641b8851a8f20eec2173e04537937331b1`
- **Observation-only invariant:** Neither `OSC 7501` bytes emitted by a child process nor `aq:*` `context_refs` ever authorize `pane.input`, `pane.resize`, or `pane.create`.
