# UDS Operations, `herdr-core` (`hc`) Adapter, and `OSC 7501` / `I5` Relay

*(Target `v0.1.0` normative contract; implementation tracked under `EPIC-002` and `EPIC-003` in [`docs/roadmap/README.md`](../roadmap/README.md).)*

`airlock` exposes a Mac-local HTTP/1.1 + NDJSON Unix domain socket server at `<AIRLOCK_HOME>/run/airlock.sock` (`mode 0600`) conforming to **Gul `Aquarium Interface Set v1` (`Rev 1.7.0`, `I1`, `I2`, `I3`, `I5`)** and `D53` (zero external TCP/WebSocket ports).

## 1. UDS Transport and `LOCAL_PEERCRED` Enforcement (`Gul I1 §3.1`)

1. **Socket & parent permissions:** `<AIRLOCK_HOME>` (`0700`), `<AIRLOCK_HOME>/run` (`0700`), `<AIRLOCK_HOME>/run/airlock.sock` (`0600`, length `<= 103` bytes).
2. **Kernel peer-UID verification (`peer_check: "uid"`):** On every accepted `net.UnixConn`, inspect raw file descriptor credentials via macOS `unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)`. Refuse and close immediately if `cred.Version != unix.XUCRED_VERSION` or `uint32(cred.Uid) != uint32(os.Geteuid())`.
3. **UDS `Host` header acceptance:** Accept `Host: localhost` (the standard HTTP/1.1 header sent by Go and `curl --unix-socket` clients over UDS); never apply a TCP port-bound `Host` allowlist.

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
  - `operations[].class`: `"read" | "read_with_effect" | "action" | "destructive" | "admin_config" | "local_only"` *(never invent `"stream_read"` or `"interactive_takeover"` — streaming reads use `"class": "read", "blocking": true, "response": "stream"`, and takeover mutations use `"class": "action"`)*.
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
      "id": "panes.list",
      "method": "GET",
      "path": "/panes",
      "class": "read",
      "remote": false,
      "actor": "user"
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
  - `Aquarium-Origin`: `"local"` or `"remote"`. Reject duplicate or malformed `Aquarium-Origin` headers with `400 INVALID_REQUEST`. When `Aquarium-Origin: remote` is supplied and `remote_terminal_enabled == false` (the `v0.1.0` default), reject with `403 REMOTE_TERMINAL_DISABLED` (`service.reload` is `remote: false` unconditionally even if `remote_terminal_enabled` is toggled on).
  - `Aquarium-Principal-Ref`: `^[a-z][a-z0-9-]{0,31}:[A-Za-z0-9_-]{16,128}$` (must match `stepup_token` `principal_ref` on takeover calls when present).
  - `Aquarium-Auth-Strength` (`session | step-up`), `Aquarium-Step-Up-At` (`YYYY-MM-DDTHH:MM:SSZ`), `Aquarium-Actor` (`user`), `Aquarium-Actor-Via` (`gul`), `Aquarium-Passive-Read` (`1`, valid only on `GET`/`HEAD` `read`), and `Aquarium-Context` (comma-separated `I5` refs, `<= 16` items, `<= 4,096` B).
- **Advisory boundary:** `Aquarium-Auth-Strength: step-up` alone is NEVER accepted as write authorization; `airlock` always verifies the cryptographic `stepup_token` signed with `<AIRLOCK_HOME>/run/stepup.key` (`docs/specs/stepup-and-takeover-security.md`).

## 4. `/api/v1/*` Request / Response Payloads and `pane.watch` NDJSON Framing

All `/api/v1/*` non-stream endpoints return `Content-Type: application/json` wrapped in `airlock.envelope/v1`:

1. **`GET /api/v1/sessions` (`sessions.list`):**
   `data: {"sessions": [{"session_id": "<core-id>", "runtime": "herdr-core", "version": "0.1.22", "pid": 12345, "pane_count": 3}]}`
2. **`GET /api/v1/panes` (`panes.list`, optional `?context_ref=<aq:...>&state=<blocked|...>`):**
   `data: {"panes": [<PaneSummary>, ...]}` where each `PaneSummary` contains:
   ```json
   {
     "pane_id": "t3",
     "session_id": "core_default",
     "pane_generation": 1,
     "name": "worker-1",
     "cwd": "/Users/example/src/project",
     "lifecycle": "live",
     "osc7501": {
       "state": "blocked",
       "kind": "permission",
       "app": "claude",
       "msg": "awaiting approval",
       "updated_at": "2026-12-23T02:00:00Z"
     },
     "context_refs": [
       "aq:git:repo:def1d916fe498a7319bc673ab7ab69b8e31e6404cdaa56222bd5ea613a920ac4",
       "aq:git:worktree:af0505fdc612ecfe26f0a012a3955d641b8851a8f20eec2173e04537937331b1",
       "aq:aquarium:epic:EPIC-003"
     ],
     "takeover": {
       "locked": false,
       "lease_id": null,
       "expires_at": null
     }
   }
   ```
   *(Zero raw terminal output bytes appear in `sessions.list` or `panes.list`.)*
3. **`GET /api/v1/panes/{pane_id}` (`pane.status`):** Returns `data: {"pane": <PaneSummary>}` (or `404 PANE_NOT_FOUND` if absent or outside the workspace/agent allowlist).
4. **`GET /api/v1/panes/{pane_id}/watch?tail_lines=200` (`pane.watch`):**
   - `Content-Type: application/x-ndjson`, read-only (`GET` body ignored; zero input capability).
   - Emits initial bounded scrollback snapshot (`<= scrollback_lines`, default `500`), followed by live delta frames and `15s` keepalive frames (`\n`-delimited compact JSON):
     - `{"type":"snapshot","seq":1,"pane_id":"t3","pane_generation":1,"lines":["..."],"osc7501":{...},"ts":"2026-12-23T02:00:00Z"}`
     - `{"type":"output","seq":2,"pane_id":"t3","pane_generation":1,"chunk":"...","ts":"2026-12-23T02:00:01Z"}`
     - `{"type":"status","seq":3,"pane_id":"t3","pane_generation":1,"osc7501":{...},"takeover":{...},"ts":"2026-12-23T02:00:02Z"}`
     - `{"type":"keepalive","seq":4,"ts":"2026-12-23T02:00:15Z"}`
5. **Takeover & Admin Mutations (`POST /api/v1/panes/{pane_id}/takeover`, `DELETE /api/v1/panes/{pane_id}/takeover`, `POST /api/v1/panes/{pane_id}/input`, `POST /api/v1/panes/{pane_id}/resize`, `POST /api/v1/service/reload`):** Defined in [`stepup-and-takeover-security.md`](stepup-and-takeover-security.md).

## 5. Non-Starting `herdr-core` (`hc`) Adapter & `OSC 7501` / `I5` Grammar

### 5.1 Non-Invasive `hc` Adapter Seam (`internal/herdr`)

- **Binary & environment:** Resolve executable from `AIRLOCK_HC_BIN` (test seam) or `hc` on `PATH`, forwarding `HC_SOCKET` / `HC_SESSION` when set and **always stripping `AQUARIUM_CONTEXT`** (`Gul D13`). **Never** execute `hc server start`, `hc server restart`, `hc server stop`, or `hc kill` — `airlock` never spawns or terminates `herdr` sessions!
- **JSON CLI contract (`internal/herdr.Client` interface):**
  - `hc server status --json` -> `{"running": true, "core": {"id": "<core-id>", "pid": 12345, "version": "0.1.22"}}` (non-zero or `"running": false` maps to `503 HERDR_UNAVAILABLE` on `/api/v1/*` while keeping `airlock doctor` `"ready"`).
  - `hc ls --json` -> array of `{address: "t3", name: "worker-1", state: "live"|"finished", created_ms: 1798000000000, cwd: "/Users/...", argv: [...], pid: 23456, program_started_ms: 1798000000500, turn: 4, reported: true, status: {state, kind, app, msg}|null, labels: {"aq_context": "...", "subagent_pane": "1"}}`.
  - `hc get <address> --json` -> single pane object; `hc read <address> --lines <N>` -> bounded scrollback text; `hc events --json` -> NDJSON live updates; `hc send <address> <data>` / resize -> invoked **only** under a verified active takeover lease.
- **Deterministic `pane_generation` fencing (`uint64 >= 1`):** Compute stable 64-bit FNV-1a / SHA-256 prefix (`(hash & 0x7fffffffffffffff) | 1`) over `core.id + "\x00" + address + "\x00" + strconv.FormatInt(created_ms, 10) + "\x00" + strconv.FormatInt(program_started_ms, 10)`. Whenever a pane closes/respawns or its foreground process restarts (`program_started_ms` changes), `pane_generation` changes automatically and invalidates any existing takeover lease (`409 PANE_GENERATION_MISMATCH`).
- **Workspace & agent-pane allowlist:** A terminal from `hc ls --json` is visible to `airlock` if and only if (a) its `labels` mark it as an agent-allocated pane (`subagent_pane == "1"` or valid `aq:*` label), OR (b) its canonical `realpath(cwd)` lies inside one of the configured `workspace_roots` in `<AIRLOCK_HOME>/config.yaml`. Unscoped personal interactive shells are invisible (`404 PANE_NOT_FOUND`).

### 5.2 `OSC 7501` Escape Grammar

Inside PTY output streams (or pre-parsed via `hc` `status`), `OSC 7501` sequences follow:

```text
ESC ] 7501 ; <key>=<val>[:<key>=<val>...] ST
```

- Framing bytes: `ESC ]` = `0x1b 0x5d`; `ST` = `ESC \` (`0x1b 0x5c`) or `BEL` (`0x07`).
- Keys (`:`-delimited):
  - `state`: `"idle" | "working" | "blocked" | "done" | "error" | "clear"` (`"clear"` or missing/unreported maps to `"unknown"` in `osc7501.state`).
  - Optional metadata (`<= 128` UTF-8 bytes each, control chars stripped): `app` (`claude`, `codex`, `gemini`, ...), `kind` (`permission`, `question`, ...), `id`, `msg`.
- Example sequence: `\x1b]7501;state=blocked:kind=permission:app=claude\x1b\\`.

### 5.3 `I5` `context_refs` Grammar and Official Project-Ref Test Vectors (`Gul §7.1–§7.5`)

- **Canonical ref regex:** `^aq:[a-z][a-z0-9]{0,31}:[a-z][a-z0-9-]{0,31}:[A-Za-z0-9][A-Za-z0-9._-]{0,186}$` (`<= 256` ASCII bytes per ref, max `16` deduplicated refs per pane). Drop malformed refs without failing pane discovery.
- **Git project & worktree ref derivation (`Gul §7.3`):** When a scoped pane's `cwd` is inside a Git worktree, resolve C-library `realpath(3)` (preserving macOS APFS on-disk letter casing) of `git -C <cwd> rev-parse --path-format=absolute --git-common-dir` -> `aq:git:repo:<sha256_hex(C)>` and `--show-toplevel` -> `aq:git:worktree:<sha256_hex(C)>` (cached per canonical `cwd` so polling `hc` does not spawn repeated `git` subprocesses).
- **Official Gul `Rev 1.7.0` §7.3 test vectors (must be asserted in unit tests):**
  - `C = "/Users/example/src/project/.git"` -> `aq:git:repo:def1d916fe498a7319bc673ab7ab69b8e31e6404cdaa56222bd5ea613a920ac4`
  - `C = "/Users/example/src/project"` -> `aq:git:worktree:af0505fdc612ecfe26f0a012a3955d641b8851a8f20eec2173e04537937331b1`
- **Observation-only invariant:** Neither `OSC 7501` bytes emitted by a child process nor `aq:*` `context_refs` ever grant workspace visibility, bypass `workspace_roots`, or authorize `pane.input` / `pane.resize`.
