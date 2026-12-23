# Step-Up HMAC Token Wire Format and Exclusive Takeover Security

*(Target `v0.1.0` normative contract; implementation tracked under `EPIC-003` in [`docs/roadmap/README.md`](../roadmap/README.md).)*

Even though `Gul` acts as the single browser/Tailnet UI gateway (`D53` / `D54`), `airlock` enforces independent **daemon-side defense-in-depth** so no misrouted proxy request, stale browser tab, or concurrent client can inject unapproved terminal input.

## 1. Shared Secret File (`<AIRLOCK_HOME>/run/stepup.key`)

- **Location & permissions:** `<AIRLOCK_HOME>/run/stepup.key`, regular file (verified via `lstat`, never a symlink), exact mode `0600` inside `0700` `<AIRLOCK_HOME>/run`, exact length `32` raw CSPRNG bytes (`crypto/rand.Read`).
- **Atomic creation:** On `airlock daemon run` startup, if `stepup.key` is absent, write `32` CSPRNG bytes to a `0600` sibling temp file, `fsync`, close, and publish via `os.Link(tmp, keyPath)` + `os.Remove(tmp)`. If `stepup.key` exists with symlink type, size `!= 32`, or `mode & 0o077 != 0`, refuse startup with exit `1`.
- **Zero disclosure:** Never log, print, or include `stepup.key` bytes or raw `stepup_token` strings in errors, `doctor` summaries, or `takeover-audit.jsonl`.

## 2. `stepup_token` Cryptographic Wire Format (`airlock.stepup/v1`)

`Gul` (same local UID, reading `<AIRLOCK_HOME>/run/stepup.key` after completing WebAuthn / local owner step-up per `Gul D47`) mints short-lived tokens verified directly by `airlock`:

```text
v1.<payload_b64url>.<sig_b64url>
```

- `payload_b64url`: `base64.RawURLEncoding.EncodeToString(payload_utf8_json)` (RFC 4648 URL-safe base64 without `=` padding).
- `sig_b64url`: `base64.RawURLEncoding.EncodeToString(HMAC_SHA256(stepup_key_32bytes, "airlock.stepup/v1." + payload_b64url))`.
- **Required `payload_utf8_json` object (`additionalProperties: false`):**
  ```json
  {
    "v": 1,
    "pane_id": "t3",
    "pane_generation": 1,
    "principal_ref": "gul-session:7f3c0d1e9a2b4c5d",
    "client_session_id": "cs_0193df987c204a91",
    "origin": "local",
    "issued_at": 1798000000,
    "expires_at": 1798000300,
    "nonce": "8f4e2b1c9a0d7e6f5c4b3a2918273645"
  }
  ```

### Verification Checklist (Constant-Time `hmac.Equal` + Injectable `Clock`)

`internal/security.Verifier` rejects a token unless **every** check passes:
1. Exactly 3 `.`-separated segments starting with `"v1"`, valid unpadded base64url decoding, and `hmac.Equal(gotSig, expectedSig) == true` (`403 STEPUP_REQUIRED` on missing/malformed/bad-signature token).
2. `v == 1`, non-empty `principal_ref` matching `^[a-z][a-z0-9-]{0,31}:[A-Za-z0-9_-]{16,128}$` (and matching `Aquarium-Principal-Ref` header when present), non-empty `client_session_id` (`^[A-Za-z0-9_-]{8,128}$`), and `nonce` (`>= 16` hex/url-safe chars).
3. `origin` is `"local"` or `"remote"` (matching `Aquarium-Origin` header when present); if `origin == "remote"` and `remote_terminal_enabled == false`, reject with `403 REMOTE_TERMINAL_DISABLED`.
4. Clock bounds against `nowUnix := clock.Now().Unix()`:
   - `issued_at <= nowUnix + 5` (max `5s` clock skew; else `403 STEPUP_REQUIRED`).
   - `expires_at > issued_at` and `(expires_at - issued_at) <= 300` (hard `300s` / 5-minute `Gul D47` ceiling; else `403 STEPUP_REQUIRED`).
   - `nowUnix < expires_at` (if `nowUnix >= expires_at`, reject with `403 STEPUP_EXPIRED`).
5. Target binding: `token.pane_id == request.pane_id` (`403 STEPUP_REQUIRED` on mismatch) and `token.pane_generation == livePane.pane_generation` (`409 PANE_GENERATION_MISMATCH` on mismatch).

## 3. Exclusive Single-Writer Takeover Lease API & Lifecycle

### 3.1 Acquire Lease (`POST /api/v1/panes/{pane_id}/takeover`)

- **Request JSON:** `{"pane_generation": 1, "stepup_token": "v1....", "force_preempt": false}`
- **Arbitration rules:**
  - Verify `pane_id` is in scope (`404 PANE_NOT_FOUND`), `pane_generation` matches live `hc` pane (`409 PANE_GENERATION_MISMATCH`), and `stepup_token` passes Section 2.
  - If no active lease exists on `pane_id` (or the same `client_session_id` + `principal_ref` re-acquires/extends with a valid newer token), issue `lease_id` (`"lease_" + 16_random_hex`) expiring at `min(token.expires_at, now + 300)`.
  - If another active `client_session_id` holds the lease:
    - When `force_preempt == false`: reject with `409 TAKEOVER_LOCKED` (`action_class: "denied"`).
    - When `force_preempt == true` AND the incoming `stepup_token` has strictly newer `issued_at` than the incumbent lease: immediately revoke the incumbent `lease_id`, append `"lease_preempted"` to `takeover-audit.jsonl`, and grant the new `lease_id`.
- **Response (`200 OK`, `airlock.envelope/v1`):**
  `data: {"lease_id": "lease_...", "pane_id": "t3", "pane_generation": 1, "expires_at": "2026-12-23T02:05:00Z"}`

### 3.2 Send Input (`POST /api/v1/panes/{pane_id}/input`) and Resize (`POST /api/v1/panes/{pane_id}/resize`)

- **`pane.input` Request JSON:** `{"lease_id": "lease_...", "pane_generation": 1, "stepup_token": "v1....", "data_b64": "<standard-base64-utf8-or-pty-bytes>"}` (`1..4096` decoded bytes per call; zero reconnect buffering or replay).
- **`pane.resize` Request JSON:** `{"lease_id": "lease_...", "pane_generation": 1, "stepup_token": "v1....", "cols": 120, "rows": 40}` (`cols` `20..500`, `rows` `5..200`).
- Both handlers re-verify on **every** call that `lease_id` is active on `pane_id`, `clock.Now() < lease.expires_at`, `stepup_token` matches the lease's `client_session_id` & `principal_ref` and is unexpired, and `livePane.pane_generation == lease.pane_generation` before forwarding to `hc`.

### 3.3 Release & Automatic Expiry Revocation (`DELETE /api/v1/panes/{pane_id}/takeover`)

- Explicit release (`DELETE /api/v1/panes/{pane_id}/takeover` with `{"lease_id": "lease_..."}` or `Aquarium-Principal-Ref` matching lease owner) is idempotent (`200 OK`).
- An internal per-lease timer scheduled at `lease.expires_at` (plus `POST /api/v1/service/reload` lease-flush when `remote_terminal_enabled` or `workspace_roots` tightens) **immediately** marks the lease revoked, notifies `pane.watch` subscribers with a `status` frame (`takeover.locked: false`), and **never kills or sends signals to the underlying `herdr` / `hc` pane**.

## 4. Redacted Local Takeover Audit Log (`<AIRLOCK_HOME>/logs/takeover-audit.jsonl`)

- Regular file (`mode 0600` inside `0700` `<AIRLOCK_HOME>/logs`, verified via `lstat`).
- Appends one compact JSON line per lifecycle event (`lease_acquired`, `lease_preempted`, `lease_released`, `lease_expired`, `lease_denied`, `input_relayed`, `resize_relayed`):
  ```json
  {"ts":"2026-12-23T02:00:05Z","event":"input_relayed","pane_id":"t3","pane_generation":1,"lease_id":"lease_01a2b3c4d5e6f708","principal_ref":"gul-session:7f3c0d1e9a2b4c5d","origin":"local","byte_count":14}
  ```
- **Strict keystroke secrecy:** Log `byte_count` (and `cols`/`rows` on resize) ONLY — **never** record `data_b64`, typed characters, or `stepup_token` strings in `takeover-audit.jsonl`.
