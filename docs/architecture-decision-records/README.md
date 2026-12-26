# Architecture Decision Records

This directory preserves **AS-IS** durable architecture decisions for Airlock.

## Decision Index

| ID | Title | Status | Notes |
| --- | --- | --- | --- |
| [ADR-0001](0001-standalone-local-uds-bridge-over-embedded-gul-pty.md) | Build Airlock as a Standalone Go Mac-Local UDS Bridge Over `herdr` Instead of Embedding PTY State in `Gul` | `Accepted` | Preserves `herdr` session survival across `Gul` restarts, Gul `D53` single external gateway, and `ADR-0058` non-interference |
| [ADR-0002](0002-daemon-enforced-stepup-hmac-and-zero-mcp.md) | Enforce Daemon-Side `stepup.key` HMAC Takeover Leases and `0-MCP` `TIDE-1` Service Introspection | `Accepted` | Rejects proxy-only trust, arbitrary shell exposure, and always-on MCP schemas; separates `status: "ready"` from `service_state` |
| [ADR-0003](0003-single-runtime-herdr-core-multi-session-lifecycle.md) | Unify on Single-Runtime `herdr-core` Multi-Session Lifecycle and Retire `herdr-tui` | `Accepted` | Retires `herdr-tui`/`tui:*`; enforces non-starting `AF_UNIX` probes, `HC_SOCKET` scrubbing, `session.create`/`delete`, and unconditional `default` protection |

## Record Contract

Every ADR states its status (`Accepted`, `Superseded`, `Deprecated`, or `Rejected`), context, decision, rejected alternatives, and consequences. Proposed decisions stay in roadmap dossiers until accepted.
