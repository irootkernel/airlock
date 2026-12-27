# ADR-0002: Enforce Daemon-Side `stepup.key` HMAC Takeover Leases and `0-MCP` `TIDE-1` Service Introspection

- **Status:** `Accepted`
- **Date:** `2026-12-23`

## Context

Terminal input injection (`pane.input`) is a high-privilege capability equivalent to local shell execution. Relying solely on upstream `Gul` UI route checks without daemon-side cryptographic verification would violate defense-in-depth. Simultaneously, optional background daemons historically caused workspace setup friction when stopped daemons were misclassified as broken installations or when idle tools registered global MCP schemas.

## Decision

1. **Daemon-side `0600` HMAC step-up verification & exclusive lock:** `airlock` generates `<AIRLOCK_HOME>/run/stepup.key` (`0600`) and independently verifies short-lived HMAC-SHA256 step-up tokens (`pane_id` + `pane_generation` + `expires_at <= 300s`) on every `pane.input` / `pane.resize` session, enforces single-writer takeover locking with zero keystroke replay, defaults `pane.watch` to read-only, scopes visibility to registered/agent panes *(historical note: the `registered-workspace` scope gate was later removed in `EPIC-005` with no `workspace_roots` gate; see [`ADR-0003`](0003-single-runtime-herdr-core-multi-session-lifecycle.md))*, and defaults `remote_terminal_enabled` to `false`.
2. **`TIDE-1B` installation vs. runtime separation:** `airlock doctor --contract --json` reports `status: "ready"` alongside `service_state: "stopped" | "running"` (`exit 0` when stopped) so Aquarium's `terminal-bridge` soft slot never blocks workspace setup when the daemon is idle.
3. **Zero MCP (`surfaces.mcp.supported: false`):** Coding agents invoke `airlock` diagnostics/context exclusively via CLI (`$use-airlock`), keeping global MCP prompt overhead at `0` bytes.

## Rejected Alternatives

- **Trust plain `Aquarium-Step-Up: true` headers over UDS without HMAC binding:** Rejected because an unauthenticated boolean header fails to bind `pane_id`, `pane_generation`, or hard 5-minute expiry inside the daemon.
- **Authorize pane access from `OSC 7501` or `I5` `context_refs` strings:** Rejected because any process inside a PTY can print arbitrary ANSI OSC sequences; pane eligibility must come from verified `herdr`/`hc` workspace metadata.
- **Expose an `airlock mcp` server for LLM terminal driving:** Rejected because Aquarium agents supervise subagents through native host delegation and `herdr`, whereas `airlock` exists for human Cockpit observability and step-up takeover (`Gul I1`/`I3`).

## Consequences

- Both `Gul` and `airlock` must run under the same macOS local UID to share `<AIRLOCK_HOME>/run/stepup.key` (`0600`) and pass `LOCAL_PEERCRED` checks.
- Expiring a step-up lease revokes only the `airlock` input stream while leaving the underlying `herdr` pane running undisturbed.
