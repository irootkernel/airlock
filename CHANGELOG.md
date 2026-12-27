# Changelog

All notable release changes to **Airlock** (`airlock` CLI/UDS daemon and paired `$use-airlock` skill) are recorded in this file.

## v0.1.1 - Unreleased

## v0.1.0 - 2026-12-28

### Added

- **Mac-local UDS terminal bridge daemon (`airlock`)**: Static Go binary (`darwin/arm64`, `CGO_ENABLED=0`) serving Gul `Rev 1.7.0` (`I1`/`I2`/`I3`/`I5`, `13` ops, `16` errors) over `0600` `airlock.sock` with strict closed 4-field `airlock.envelope/v1`, `LOCAL_PEERCRED` same-UID verification, and zero TCP ports.
- **Single-runtime multi-session `herdr-core` (`hc 0.1.23+`) adapter (`herdr-core-sessions/v1`)**: Non-starting `AF_UNIX` JSON-RPC 2.0 session discovery (`default` synthesized + named sessions `running`/`stopped`), canonical `core:<session>:...` IDs (bare `<addr>` fallback for `tether`), mandatory child env scrubbing (`AQUARIUM_CONTEXT`, `HC_SOCKET`, `HC_SESSION`, `HC_TERMINAL_*`, `HERDR_*`), native directory workspaces without `workspace_roots`, `[C]`/`c-` agent metadata, `OSC 7501` states, and `I5` `aq:git:{repo,worktree}` refs.
- **Step-up HMAC takeover, session lifecycle, and background `pane.create`**: `0600` `32`-byte `stepup.key` verification (`<= 300s` TTL, `Aquarium-Actor: user` only) covering single-writer takeover (`hc keys` / `hc send --force`, `422 TARGET_INCOMPATIBLE` resize), `POST /api/v1/sessions` (`session.create`), default-protected `DELETE /api/v1/sessions/{session_id}` (`park`/`purge`, unconditional `403 DEFAULT_SESSION_PROTECTED`, `409 SESSION_NOT_EMPTY`), detached `POST /api/v1/panes` (`409 SESSION_STOPPED`), and redacted `0600` `takeover-audit.jsonl` (`500 AUDIT_WRITE_FAILED` on session-audit write failure).
- **`TIDE v1.0` conformance (`0` MCP) and paired `$use-airlock` skill**: Zero-access `version --contract --json`, zero-write `doctor` (`status: "ready"` vs. `service_state`), 3-key `config`, `daemon`, `context`, `global`-scope `clean`, and embedded `tide-tree-sha256/v1` skill digest.
