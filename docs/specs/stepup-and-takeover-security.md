# Step-Up HMAC Token Wire Format, Exclusive Takeover, Session Lifecycle, and Pane-Creation Security

*(Shipped `v0.1.0` baseline including `EPIC-008` `session.create` and default-protected `session.delete` verification; see [`ADR-0003`](../architecture-decision-records/0003-single-runtime-herdr-core-multi-session-lifecycle.md).)*

Even though `Gul` acts as the single browser/Tailnet UI gateway (`D53` / `D54`) and `tether` runs as a separate daemon, `airlock` enforces independent **daemon-side defense-in-depth** so no misrouted proxy request, stale browser tab, same-UID script, or concurrent client can inject unapproved terminal input, start/delete sessions, or spawn unauthorized panes.

## 1. Shared Secret File (`<AIRLOCK_HOME>/run/stepup.key`) and Strict `actor: user` Boundary

- **Location & permissions:** `<AIRLOCK_HOME>/run/stepup.key`, regular non-symlink file, mode `0600` inside `0700` `<AIRLOCK_HOME>/run`, exact length `32` CSPRNG bytes.
- **Zero agent-header bypass (`ADR-0002`):** `airlock` NEVER accepts `Aquarium-Actor: agent`. All step-up-protected mutations (`session.create`, `session.delete`, `pane.takeover.acquire`, `pane.input`, `pane.resize`, `pane.create`) require a valid `stepup.key` HMAC token (`pane.takeover.release` accepts a matching `lease_id` or `Aquarium-Principal-Ref`; local-only `service.reload` is gated by `LOCAL_PEERCRED` same-UID peer check and `Aquarium-Actor: user` header policy without HMAC).
- **Zero disclosure:** Never log or echo `stepup.key` bytes, raw `stepup_token` strings, keystroke bytes, or command arguments in errors, `doctor` summaries, or `takeover-audit.jsonl`.

## 2. `stepup_token` Cryptographic Wire Format (`airlock.stepup/v1`)

```text
v1.<payload_b64url>.<sig_b64url>
```

- `payload_b64url`: unpadded RFC 4648 URL-safe base64 of strict closed UTF-8 JSON (unknown fields and trailing JSON tokens rejected).
- `sig_b64url`: unpadded base64url of `HMAC_SHA256(stepup_key_32bytes, "airlock.stepup/v1." + payload_b64url)`.
- Common bounds: `v == 1`, valid `principal_ref`, `client_session_id`, `nonce` (`>= 16` chars), `origin` (`local` | `remote`; `403 REMOTE_TERMINAL_DISABLED` when `remote` and disabled), `issued_at <= now + 5` (overflow-safe), `0 < expires_at - issued_at <= 300`, and `now < expires_at` (`403 STEPUP_EXPIRED`).

### 2.1 Existing-Pane Takeover Claims (`operation` omitted or `"pane.takeover"`)

Binds `(pane_id, pane_generation)` (`core:<session>:<addr>`). `pane_id` mismatch returns `403 STEPUP_REQUIRED`; `pane_generation` mismatch returns `409 PANE_GENERATION_MISMATCH`.

### 2.2 New-Pane Creation Claims (`operation: "pane.create"`)

Binds 1:1 to `(session_id, workspace_id, target_pane_id, mode, cwd, command)` (only `"background"` supported on `herdr-core`; layout modes return `422 TARGET_INCOMPATIBLE`). Requires an explicit live anchor when `cwd == ""`, verifies canonical `EvalSymlinks` + `IsDir`, consumes `nonce` once in memory until `expires_at`, and rejects stopped sessions with `409 SESSION_STOPPED`.

### 2.3 Session Creation Claims (`operation: "session.create"`)

```json
{
  "v": 1,
  "operation": "session.create",
  "session_name": "ops",
  "principal_ref": "gul-session:7f3c0d1e9a2b4c5d",
  "client_session_id": "cs_0193df987c204a91",
  "origin": "local",
  "issued_at": 1798000000,
  "expires_at": 1798000300,
  "nonce": "8f4e2b1c9a0d7e6f5c4b3a2918273645"
}
```

Validates `session_name` (`^[a-z0-9][a-z0-9_-]{0,27}$`), `<= 103`-byte socket path budget, exact `session_name` binding, stopped/safe session dir, per-session serialization, and one-time in-memory `nonce` consumption before `StartSession`.

### 2.4 Session Deletion Claims (`operation: "session.delete"`)

```json
{
  "v": 1,
  "operation": "session.delete",
  "session_id": "core:ops",
  "mode": "purge",
  "force": false,
  "principal_ref": "gul-session:7f3c0d1e9a2b4c5d",
  "client_session_id": "cs_0193df987c204a91",
  "origin": "local",
  "issued_at": 1798000000,
  "expires_at": 1798000300,
  "nonce": "8f4e2b1c9a0d7e6f5c4b3a2918273645"
}
```

- **Unconditional `default` protection:** `default`, `core:default`, `default.sock`, and `core:default.sock` are rejected with `403 DEFAULT_SESSION_PROTECTED` **before** header checks, body parsing, token verification, probing, or filesystem access (even when `Aquarium-Origin: remote` and `force: true`).
- Requires canonical `core:<name>`, `mode` in `{"park", "purge"}`, exact 1:1 `(session_id, mode, force)` binding, `409 SESSION_NOT_EMPTY` when live panes exist without `force: true`, one-time `nonce` consumption before mutation, `DefinitelyStopped` + PID exit verification before `purge` directory removal, and symlink/ownership checks confining removal strictly to `<state_dir>/<name>`.

## 3. Exclusive Single-Writer Takeover Lease API & Lifecycle

- `POST /api/v1/panes/{pane_id}/takeover`: Issues `lease_id` (`lease_<16hex>`) expiring at `min(token.expires_at, now + 300)`. Contention returns `409 TAKEOVER_LOCKED` unless `force_preempt: true` with strictly newer `issued_at`.
- `POST /api/v1/panes/{pane_id}/input`: `1..4096` decoded base64 bytes, zero buffering/replay; re-verifies lease + token + generation on every call.
- `POST /api/v1/panes/{pane_id}/resize`: Re-verifies lease + token + generation, then returns `422 TARGET_INCOMPATIBLE` on `hc 0.1.23+`.
- `DELETE /api/v1/panes/{pane_id}/takeover`: Idempotent release accepting a matching `lease_id` or `Aquarium-Principal-Ref` (no `stepup_token` required). Expiry timers and `service.reload` policy tightening immediately revoke leases, broadcast `takeover.locked: false` on `pane.watch`, and leave `hc` panes running undisturbed.

## 4. Redacted Local Audit Log (`<AIRLOCK_HOME>/logs/takeover-audit.jsonl`)

- Regular non-symlink file (`mode 0600` inside `0700` `<AIRLOCK_HOME>/logs`).
- Closed event vocabulary: `lease_acquired`, `lease_preempted`, `lease_released`, `lease_expired`, `lease_denied`, `input_relayed`, `resize_relayed`, `pane_created`, `session_created`, `session_deleted`.
- Session lifecycle audit write failures (`session_created`, `session_deleted`) surface explicitly as `500 AUDIT_WRITE_FAILED` (`action_class: "operator_repair"`, `retryable: false`).
- Raw `data_b64`, typed characters, shell command arguments, `stepup_token` strings, and `stepup.key` bytes are structurally excluded.
