# UDS Operations, `herdr-core` Multi-Session Adapter, and `OSC 7501` / `I5` Relay

*(Shipped `v0.1.0` baseline unified on single-runtime multi-session `herdr-core` (`hc 0.1.23+`) under `EPIC-008` / [`ADR-0003`](../architecture-decision-records/0003-single-runtime-herdr-core-multi-session-lifecycle.md).)*

`airlock` exposes a Mac-local HTTP/1.1 + NDJSON Unix domain socket server at `<AIRLOCK_HOME>/run/airlock.sock` (`mode 0600`) conforming to **Gul `Aquarium Interface Set v1` (`Rev 1.7.0`, `I1`, `I2`, `I3`, `I5`)** and `D53` (zero external TCP/WebSocket ports, independent of `tether`).

## 1. UDS Transport, `LOCAL_PEERCRED`, and Independent Daemon Boundary (`Gul I1 §3.1`)

1. **Socket & parent permissions:** `<AIRLOCK_HOME>` (`0700`), `<AIRLOCK_HOME>/run` (`0700`), `<AIRLOCK_HOME>/run/airlock.sock` (`0600`, length `<= 103` bytes).
2. **Kernel peer-UID verification (`peer_check: "uid"`):** On every accepted `net.UnixConn`, inspect raw file descriptor credentials via macOS `unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)`. Refuse and close immediately if `cred.Version != unix.XUCRED_VERSION` or `uint32(cred.Uid) != uint32(os.Geteuid())`.
3. **UDS `Host` header acceptance:** Accept `Host: localhost` (standard HTTP/1.1 header sent by Go and `curl --unix-socket` clients over UDS); never apply a TCP port-bound `Host` allowlist.
4. **Independent daemon boundary (`airlock` vs. `tether`) & closed 4-field `airlock.envelope/v1`:** `airlock` serves human Cockpit operations exclusively (`Aquarium-Actor: user`, `stepup.key` HMAC required on `session.create`, `session.delete`, `pane.create`, `pane.takeover.acquire`, `pane.input`, and `pane.resize`; `pane.takeover.release` matches `lease_id` or `Aquarium-Principal-Ref`; local-only `service.reload` uses `LOCAL_PEERCRED` + `Aquarium-Actor: user` without HMAC) and never hosts agent-delegated `open`/`close` ownership ledgers. All `/api/v1/*` non-stream success responses strictly emit the closed 4-field envelope (`schema`, `ok`, `data`, `request_id` only; zero non-standard top-level compatibility fields). `tether` may optionally issue an unauthenticated read-only `GET /api/v1/panes/core%3A<session>%3A<addr>` (URL-encoded `%3A`, zero `Aquarium-*` headers) and read `data.pane.takeover.locked`.

## 2. Normative Gul `I1` & `I3` Discovery Payloads

### 2.1 `GET /aquarium/v1/describe` (`aquarium.describe/v1`, `Gul §3.2`)

*(Returns raw `aquarium.describe/v1` JSON directly at the root — NOT wrapped in `airlock.envelope/v1`.)*

```json
{
  "schema": "aquarium.describe/v1",
  "tool": "airlock",
  "tool_version": "v0.1.0",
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
    "herdr-core-sessions",
    "osc-7501",
    "context-refs"
  ],
  "content_origins": []
}
```

- **Contract Bundle Digest Framing (`Gul §9.1`, `AQCB` Magic `41 51 43 42 01`):**
  - Single-file schema contract: `sha256:<lowercase-hex>` over raw entrypoint bytes (`{}` -> `sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a`).
  - Multi-file schema bundle: `0x41 0x51 0x43 0x42 0x01 || uint64_be(len(entry_path)) || entry_path || uint64_be(file_count)` followed by bytewise-sorted files `uint64_be(len(path)) || path || uint64_be(len(body)) || body` (entry `"a"` = `{"$ref":"b"}`, `"b"` = `{}` -> `sha256:c66d071d7daa6365409cf185405b8fe39b8abe8e87ce904cd3e470ef543dd01e`).

### 2.2 `GET /aquarium/v1/operations` (`aquarium.operation-manifest/v1`, `Gul §5.1–§5.4`)

`airlock` declares **13 operations** and **16 closed error codes**:

- Operations:
  - Read (`class: "read"`): `sessions.list` (`GET /sessions`), `workspaces.list` (`GET /workspaces`), `panes.list` (`GET /panes`), `pane.status` (`GET /panes/{pane_id}`), `pane.watch` (`GET /panes/{pane_id}/watch`, `blocking: true`, `response: "stream"`).
  - Action (`class: "action"`): `session.create` (`POST /sessions`, `idempotency: "none"`), `pane.create` (`POST /panes`, `idempotency: "none"`), `pane.takeover.acquire` (`POST /panes/{pane_id}/takeover`, `idempotency: "key-optional"`), `pane.takeover.release` (`DELETE /panes/{pane_id}/takeover`, `idempotency: "natural"`), `pane.input` (`POST /panes/{pane_id}/input`, `idempotency: "none"`), `pane.resize` (`POST /panes/{pane_id}/resize`, `idempotency: "natural"`).
  - Destructive (`class: "destructive"`): `session.delete` (`DELETE /sessions/{session_id}`, `idempotency: "none"`).
  - Admin (`class: "admin_config"`): `service.reload` (`POST /service/reload`, `remote: false`, `idempotency: "natural"`).
- Errors (`16` closed codes):
  - `HERDR_UNAVAILABLE` (`503`, `unavailable`), `PANE_NOT_FOUND` (`404`, `target_missing`), `SESSION_NOT_FOUND` (`404`, `target_missing`), `SESSION_ALREADY_RUNNING` (`409`, `refresh`), `SESSION_NOT_EMPTY` (`409`, `denied`), `SESSION_STOPPED` (`409`, `refresh`), `DEFAULT_SESSION_PROTECTED` (`403`, `denied`), `AUDIT_WRITE_FAILED` (`500`, `operator_repair`), `WORKSPACE_NOT_FOUND` (`404`, `target_missing`), `TARGET_INCOMPATIBLE` (`422`, `target_incompatible`), `PANE_GENERATION_MISMATCH` (`409`, `refresh`), `TAKEOVER_LOCKED` (`409`, `denied`), `STEPUP_REQUIRED` (`403`, `denied`), `STEPUP_EXPIRED` (`403`, `refresh`), `REMOTE_TERMINAL_DISABLED` (`403`, `denied`), `INVALID_REQUEST` (`400`, `fix_request`).

## 3. `I2` `Aquarium-*` Request Headers (`Gul §4.1–§4.2`)

- Optional single-valued headers validated when present: `Aquarium-Request-Id` (`^[A-Za-z0-9_-]{16,64}$`), `Aquarium-Origin` (`local` | `remote`; `remote` rejected with `403 REMOTE_TERMINAL_DISABLED` when `remote_terminal_enabled == false`; `service.reload` is `remote: false` unconditionally), `Aquarium-Principal-Ref` (`^[a-z][a-z0-9-]{0,31}:[A-Za-z0-9_-]{16,128}$`), `Aquarium-Auth-Strength`, `Aquarium-Step-Up-At`, `Aquarium-Actor` (`user` only; `agent` rejected with `400 INVALID_REQUEST`), `Aquarium-Actor-Via` (`gul` only), `Aquarium-Passive-Read` (`1`, `GET`/`HEAD` only), and `Aquarium-Context` (comma-separated `I5` refs, `<= 16` items, `<= 4,096` B).
- **Advisory boundary:** Headers alone never authorize step-up-protected mutations (`session.create`, `session.delete`, `pane.create`, `pane.takeover.acquire`, `pane.input`, `pane.resize`); `stepup.key` HMAC tokens are verified on those operations ([`stepup-and-takeover-security.md`](stepup-and-takeover-security.md)). `pane.takeover.release` checks matching `lease_id` or `Aquarium-Principal-Ref`, and local-only `service.reload` (`remote: false`) relies on `LOCAL_PEERCRED` same-UID peer verification plus header policy checks without HMAC. Note that `DELETE /api/v1/sessions/{default|core:default|default.sock}` rejects unconditionally with `403 DEFAULT_SESSION_PROTECTED` **before** header policy checks.

## 4. Canonical `herdr-core` Addressing, `/api/v1/*` Payloads, and `pane.watch` NDJSON Framing

### 4.1 Canonical Session, Workspace, and Pane Identifiers (`<= 128` chars)

| Entity | Canonical Format | Example |
| --- | --- | --- |
| `session_id` | `core:<session_name>` | `core:default`, `core:ops` |
| `workspace_id` | `core:<session_name>:ws_<12hex>` | `core:default:ws_a1b2c3d4e5f6` |
| `tab_id` | `null` | `null` (`herdr-core` has no tab layer) |
| `pane_id` | `core:<session_name>:<addr>` | `core:ops:t3` (legacy bare `<addr>` resolves to `core:default:<addr>` on reads) |

Session names match `^[a-z0-9][a-z0-9_-]{0,27}$` (dot-free, `<= 28` chars).

### 4.2 `/api/v1/*` Payloads

1. **`GET /api/v1/sessions` (`sessions.list`):** Lists discovered regular non-symlink same-UID session directories under `${XDG_STATE_HOME:-~/.local/state}/herdr-core` (`default` always synthesized first with `is_default: true, deletable: false`), reporting `state: "running" | "stopped"`, `version`, `pid`, `workspace_count`, `pane_count`, `live_panes`, `total_panes`, and `socket_path`. Stopped sessions are never auto-started.
2. **`POST /api/v1/sessions` (`session.create`, `class: "action"`, `idempotency: "none"`):** Request `{"session_name":"ops","stepup_token":"v1...."}`. Validates `<= 103`-byte socket path budget, rejects running duplicates with `409 SESSION_ALREADY_RUNNING`, consumes `nonce` once, invokes `hc server start --json` with scrubbed env (`HC_SESSION=ops`), waits for `AF_UNIX` readiness, appends redacted `session_created` to `takeover-audit.jsonl` (`500 AUDIT_WRITE_FAILED` on write failure), and returns `data: {"session": <SessionSummary>}`.
3. **`DELETE /api/v1/sessions/{session_id}` (`session.delete`, `class: "destructive"`, `idempotency: "none"`):** Request `{"mode":"park"|"purge","force":bool,"stepup_token":"v1...."}` (default `mode: "purge"`). Unconditionally protects `default` / `core:default` / `default.sock` (`403 DEFAULT_SESSION_PROTECTED`), returns `409 SESSION_NOT_EMPTY` when live panes exist without `force: true`, stops via `hc server stop --json`, verifies `DefinitelyStopped` + PID exit, preserves dir on `park` or removes only `<state_dir>/<name>` on `purge`, appends redacted `session_deleted` (`500 AUDIT_WRITE_FAILED` on write failure), and returns `data: {"session_id":"core:ops","mode":"...","forced":bool,"deleted":true}`.
4. **`GET /api/v1/workspaces` (`workspaces.list`, optional `?session_id=`):** Projects running session terminals into `core:<session>:ws_<12hex>` groupings with `cwd`, `repo_root`, `is_linked_worktree`, `pane_count`, `tabs: []`, and `context_refs`.
5. **`GET /api/v1/panes` (`panes.list`, optional `?session_id=&workspace_id=&context_ref=&state=`):** Returns `data: {"panes": [<PaneSummary>, ...]}` where each `PaneSummary` includes `pane_id`, `local_pane_id`, `runtime: "herdr-core"`, `session_id`, `workspace_id`, `tab_id: null`, `pane_generation`, `name`, `display_name` (`[C] <role>-<id>` for `c-[a-z0-9_-]+` names), `agent_pane` (`c-*`, `subagent_pane=1`, or `owner=tether`), `herdr_space` (`herdr.space`), `herdr_tab` (`herdr.tab`), `cwd` (preferring `foreground.cwd`), `lifecycle`, `osc7501`, `context_refs`, and `takeover`.
6. **`POST /api/v1/panes` (`pane.create`, `idempotency: "none"`):** Supports `mode: "background"` (default) via `hc run --json --bg --outlive-parent --no-parent`; returns `409 SESSION_STOPPED` when the target session is stopped and `422 TARGET_INCOMPATIBLE` for layout modes (`split-*`, `new-tab`, `new-workspace`). Enforces 6-field `stepup.key` HMAC binding, anchored `cwd` validation, and one-time `nonce` consumption.
7. **`GET /api/v1/panes/{pane_id}` (`pane.status`):** Returns `data: {"pane": <PaneSummary>}` (URL-encoded `%3A` supported for `tether` zero-header advisory lock checks).
8. **`GET /api/v1/panes/{pane_id}/watch?tail_lines=200` (`pane.watch`):** Read-only `application/x-ndjson` stream emitting `snapshot`, `output`, `status`, and `15s` `keepalive` frames.
9. **Takeover & Admin Mutations (`POST/DELETE /api/v1/panes/{pane_id}/takeover`, `/input`, `/resize`, `/api/v1/service/reload`):** Defined in [`stepup-and-takeover-security.md`](stepup-and-takeover-security.md).

## 5. `herdr-core` (`hc`) Multi-Session Adapter & `OSC 7501` / `I5` Grammar

### 5.1 Non-Starting `AF_UNIX` Discovery & Child Env Scrubbing (`ADR-0003`)

- **State dir & socket path:** `${XDG_STATE_HOME}/herdr-core` (when `XDG_STATE_HOME` is absolute) or `${HOME}/.local/state/herdr-core`; socket `<state_dir>/<name>/<name>.sock` validated against the macOS `103`-byte `sun_path` budget.
- **In-process JSON-RPC 2.0 probe:** Verifies directory and socket are non-symlink and owned by `os.Geteuid()`, then exchanges `hello` (`protocol: 1`) -> `server.status` (strict `jsonrpc: "2.0"`, matching `id`, numeric `generation`, non-empty `core.id`, `pid > 0`, `live`/`finished` counts, `64 KiB` line limit, `500ms` timeout).
- **Mandatory child env scrub:** Every `hc` (`AIRLOCK_HC_BIN` override or `hc` on `PATH`) invocation strips `AQUARIUM_CONTEXT`, `HC_SOCKET`, `HC_SESSION`, `HC_TERMINAL_*`, and `HERDR_*`, then appends `HC_SESSION=<session_name>`.
- **Non-destructive guard:** `ExecClient.runHC` blocks `kill`, `rm`, `resize`, and `server <non-status>`. Lifecycle commands (`server start|stop --json`) run exclusively through step-up-verified `StartSession` / `StopSession`, with `default` unconditionally blocked on `StopSession`.

### 5.2 `hc 0.1.23+` Panes, `pane_generation`, Input & Resize

- `hc ls --json` / `hc get <addr> --json` enrich `foreground.cwd` over launch `cwd`.
- `pane_generation`: `FNV-1a64("core\x00" + core.id + "\x00" + address + "\x00" + created_ms + "\x00" + program_started_ms) & 0x7fffffffffffffff | 1`.
- `pane.input`: Routes control/navigation/single keys through `hc keys <addr> <keys...>` and newline-submitted lines through `hc send --force <addr> <line>` (unblocking `blocked` dialogs on `hc 0.1.23+`).
- `pane.resize`: Returns `422 TARGET_INCOMPATIBLE` because `hc 0.1.23+` ships no external CLI resize subcommand.

### 5.3 `OSC 7501` Escape Grammar & `I5` `context_refs`

- **`OSC 7501`:** `ESC ] 7501 ; <key>=<val>[:<key>=<val>...] ST` (`state`: `idle | working | blocked | done | error | clear -> unknown`; optional `app`, `kind`, `id`, `msg` `<= 128` UTF-8 B).
- **`I5` `context_refs`:** `^aq:[a-z][a-z0-9]{0,31}:[a-z][a-z0-9-]{0,31}:[A-Za-z0-9][A-Za-z0-9._-]{0,186}$` (`<= 256` B, max `16` deduplicated refs/pane). Official Gul `Rev 1.7.0` §7.3 vectors:
  - `C = "/Users/example/src/project/.git"` -> `aq:git:repo:def1d916fe498a7319bc673ab7ab69b8e31e6404cdaa56222bd5ea613a920ac4`
  - `C = "/Users/example/src/project"` -> `aq:git:worktree:af0505fdc612ecfe26f0a012a3955d641b8851a8f20eec2173e04537937331b1`
- **Observation-only invariant:** `OSC 7501` bytes and `aq:*` `context_refs` never authorize any mutating operation.
