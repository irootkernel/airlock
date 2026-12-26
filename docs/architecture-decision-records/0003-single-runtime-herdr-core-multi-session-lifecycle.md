# ADR-0003: Unify on Single-Runtime `herdr-core` Multi-Session Lifecycle and Retire `herdr-tui`

- **Status:** `Accepted`
- **Date:** `2026-12-26`

## Context

Supporting both `herdr-tui` (`herdr 0.9.5+`) and `herdr-core` (`hc 0.1.23+`) duplicated discovery, routing, layout-mode handling, and test fixtures across two incompatible multiplexing models. Operators standardized on `herdr-core` named sessions (`default` plus optional project/ops sessions under `${XDG_STATE_HOME:-~/.local/state}/herdr-core/<name>/`) while requiring strict isolation from ambient `HC_SOCKET` / `HC_TERMINAL_*` / `HERDR_*` / `AQUARIUM_CONTEXT` variables, zero auto-starting on read probes, and safe multi-session creation/deletion semantics without risking the primary `default` session.

## Decision

1. **Single-runtime `herdr-core` (`hc 0.1.23+`) architecture:** Retire `herdr-tui`, `AIRLOCK_HERDR_BIN`, `tui:*` identifiers, and `herdr-dual-runtime`. Expose `herdr-core-sessions/v1` in `tide.contract/v1` and `herdr-core-sessions` in `/aquarium/v1/describe`, keeping `core:<session>`, `core:<session>:ws_<12hex>`, and `core:<session>:<addr>` (plus bare `<addr>` fallback to `core:default:<addr>` on reads).
2. **Non-starting `AF_UNIX` JSON-RPC 2.0 discovery & scrubbed per-session `hc` execution:** Discover regular non-symlink same-UID directories under `${XDG_STATE_HOME:-~/.local/state}/herdr-core`, synthesize `default` (`is_default: true, deletable: false`), and probe `<name>.sock` in-process via `hello` -> `server.status` without invoking `hc` or starting stopped sessions. Scrub `AQUARIUM_CONTEXT`, `HC_SOCKET`, `HC_SESSION`, `HC_TERMINAL_*`, and `HERDR_*` before every `hc` invocation and pin `HC_SESSION=<name>`.
3. **Step-up-verified `session.create` / `session.delete` & unconditional `default` protection:** Expose `POST /api/v1/sessions` (`class: "action"`, `idempotency: "none"`) and `DELETE /api/v1/sessions/{session_id}` (`class: "destructive"`, `idempotency: "none"`, `park`/`purge`) bound 1:1 to `airlock.stepup/v1` HMAC tokens with one-time in-memory nonce consumption. Reject `default` / `core:default` / `default.sock` / `core:default.sock` unconditionally with `403 DEFAULT_SESSION_PROTECTED` before header policy checks, body parsing, or probing. Surface post-mutation audit failures explicitly with `500 AUDIT_WRITE_FAILED`.
4. **Closed 4-field `airlock.envelope/v1` preserved:** Keep exact `schema`, `ok`, `data`, `request_id` keys on success responses with zero non-standard compatibility fields for `tether` interop (`GET /api/v1/panes/core%3A<session>%3A<addr>` with zero `Aquarium-*` headers).

## Rejected Alternatives

- **Retain dual-runtime `herdr-tui` + `herdr-core` routing:** Rejected due to unnecessary adapter complexity, conflicting `tab`/`split` semantics, and unused runtime surface after standardizing on `herdr-core`.
- **Add a top-level `"takeover"` convenience field to `GET /api/v1/panes/{pane_id}`:** Rejected to preserve strict closed 4-field `airlock.envelope/v1` contract integrity across Gul and `tether`.
- **Run `hc server status` for every session during discovery:** Rejected because CLI startup overhead and ambient `HC_SOCKET` leakage risk misrouting or unintentionally starting stopped sessions; in-process `AF_UNIX` probes are non-starting and strictly path-scoped.

## Consequences

- `herdr-core` sessions can be listed (`running` and `stopped`), created, parked, or purged safely over `airlock.sock` with redacted `session_created` / `session_deleted` records in `0600` `logs/takeover-audit.jsonl`.
- `pane.resize` and layout `pane.create` modes (`split-*`, `new-tab`, `new-workspace`) consistently return `422 TARGET_INCOMPATIBLE` on `hc 0.1.23+`.
- Callers requesting `herdr-tui` (`tui:*`) IDs receive `404 PANE_NOT_FOUND` / `400 INVALID_REQUEST`.
