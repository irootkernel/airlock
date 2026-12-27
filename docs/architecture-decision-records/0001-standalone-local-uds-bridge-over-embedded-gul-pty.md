# ADR-0001: Build Airlock as a Standalone Go Mac-Local UDS Bridge Over `herdr` Instead of Embedding PTY State in `Gul`

- **Status:** `Accepted`
- **Date:** `2026-12-19`

## Context

Aquarium workflows (`$aquarium:epic-squad`, `$aquarium:initiative-commander`, `$aquarium:herdr-review`, and `herdr-zcode`) execute coding and review agents inside local `herdr` / `herdr-core` (`hc`) terminal panes emitting **OSC 7501** status transitions (`idle`, `working`, `blocked`, `done`, `error`, `unknown`). Operators using `Gul` (desktop or Tailnet iPad/iPhone Cockpit) need to inspect and occasionally take over `blocked` agent panes without violating `Gul` `D53` (single external HTTPS gateway, zero extra tool TCP ports) or `ADR-0058` (`Gul` never owns sibling tool lifecycles, and tool absence never blocks Cockpit operation).

## Decision

1. Implement `airlock` in Go (`1.27.5+`, aligning natively with `gul`, `haepari`, and `haeryong` UDS/I1 implementations on macOS `darwin/arm64`) as a standalone Mac-local UDS daemon (`~/.root-kernel/airlock/run/airlock.sock`, `mode 0600`, `peer_check: "uid"`).
2. Delegate actual PTY multiplexing and process persistence entirely to `herdr` / `hc`, bridging only registered workspace panes and agent-allocated panes (`OSC 7501` + `I5` `context_refs`) *(historical note: the `registered-workspace` scope gate was later removed in `EPIC-005` with no `workspace_roots` gate; see [`ADR-0003`](0003-single-runtime-herdr-core-multi-session-lifecycle.md))*.
3. Keep `airlock` 100% free of TCP listeners and web UIs; dock with `Gul` post-`INIT-08` once Gul ratifies its `I3 v1.7` bidirectional stream ADR (`E35+`).

## Rejected Alternatives

- **Embed PTY / `herdr` adapter code directly inside `gul/internal/host`:** Rejected because restarting or updating `Gul` would sever active terminal attachments and tightly couple `Gul` releases to internal `herdr` TUI/Core protocol updates, violating `ADR-0058`.
- **Build a brand-new PTY multiplexer (`/dev/ptmx`) inside `airlock`:** Rejected because `herdr` and `hc` already own pane lifecycles and `OSC 7501` state tracking across Aquarium workflows; a second PTY owner would fragment agent supervision.
- **Expose a localhost WebSocket/HTTP port directly from `airlock`:** Rejected under Gul `D53` because any localhost TCP port bypasses same-UID UDS `LOCAL_PEERCRED` isolation and creates a cross-origin browser attack surface.

## Consequences

- `Gul`, `airlock`, and `herdr` can each restart or upgrade independently without killing running agent workflows.
- `airlock` socket paths must stay strictly under macOS's `103`-byte `sun_path` limit (`~/.root-kernel/airlock/run/airlock.sock` is ~`51` bytes).
