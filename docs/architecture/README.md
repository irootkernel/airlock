# Architecture

Airlock is a thin, Mac-local Unix domain socket (`UDS`) bridge daemon and CLI (`airlock`, Go `1.27.5+`, `0` MCP) paired with `skills/use-airlock`. It sits between **Gul** (the single Aquarium Cockpit UI & external gateway) and multi-session **`herdr-core` (`hc 0.1.23+`)** (the host terminal multiplexer running AI coding agents and reviewers).

## Core Architectural Boundaries

```text
[Gul Cockpit (Mac Desktop / Tailnet HTTPS Gateway)]
        |  Mac-local UDS only: ~/.root-kernel/airlock/run/airlock.sock (0600, peer_check: uid)
        |  + ~/.root-kernel/airlock/run/stepup.key (0600 HMAC-SHA256 pane/session-bound lease)
        v
[Airlock Daemon (`airlock daemon run`)]
  - TIDE-CLI / TIDE-1A / TIDE-1B (`herdr-core-sessions/v1`, `service_state: running|stopped`, 0 MCP)
  - Gul I1/I3 endpoints (`13` ops, `16` errors), non-starting AF_UNIX session discovery, single-writer takeover lock
        |
        v
[Host Multi-Session `herdr-core` (`hc 0.1.23+`) Multiplexers]
  - `${XDG_STATE_HOME:-~/.local/state}/herdr-core/<name>/<name>.sock` (`default` protected + named sessions)
  - Owns real PTYs, pane lifecycles, OSC 7501 states, and agent processes
```

1. **Lifecycle Decoupling (`ADR-0001` & Gul `ADR-0058`):**
   - `airlock` neither embeds inside `Gul` nor replaces `herdr`. Restarting `Gul` or restarting `airlock` never terminates `herdr` panes. Conversely, stopping `airlock` degrades only Gul's optional terminal bridge surface while `airlock doctor` still reports `status: "ready", service_state: "stopped"` (`exit 0`).
2. **Single External Gateway Preservation (Gul `D53` / `D54`):**
   - `airlock` opens **zero TCP/HTTP/WebSocket ports** and serves **zero standalone web UI**. All browser/Wails rendering and Tailnet authentication remain exclusively in `Gul`.
3. **CLI-First `0-MCP` & Soft-Slot Onboarding (`ADR-0002`):**
   - Exposes `surfaces.mcp.supported: false` so coding agents incur zero global MCP schema token overhead. Integrates with Aquarium via `tool-catalog.json`'s optional `terminal-bridge` soft capability slot.
4. **Unified `~/.root-kernel/airlock` Home & `< 103`-Byte Socket Safety:**
   - Uses `${AIRLOCK_HOME:-${ROOT_KERNEL_HOME:-~/.root-kernel}/airlock}` (`0700`), keeping `run/airlock.sock` around `51` bytes on standard macOS user paths (`<= 103`-byte `sun_path` limit). Repository-local test sandboxes use tracked `config.template.yaml` + gitignored `/config.yaml` (`isolation_dir`) or `/tmp` short paths.

## Package Responsibilities

| Package / Directory | Responsibility |
| --- | --- |
| [`cmd/airlock/`](../../cmd/airlock/) | Thin `main` composition root wiring CLI args, stdio streams, and `0`/`1`/`2` exit status into `internal/cli` |
| [`internal/cli/`](../../internal/cli/) | `TIDE-CLI` parser and human/JSON formatters for `version`, `doctor`, `config`, `daemon`, `context`, and `clean` |
| [`internal/config/`](../../internal/config/) | `AIRLOCK_HOME` / `ROOT_KERNEL_HOME` resolution, `< 103`-byte `sun_path` validation, and `config.yaml` loader, initializer, and resetter |
| [`internal/daemon/`](../../internal/daemon/) | Foreground/background daemon supervision, lockfile/PID hygiene, signal handling, and graceful stream drain |
| [`internal/uds/`](../../internal/uds/) | `0600` UDS listener, macOS `LOCAL_PEERCRED` same-UID guard, and Gul `I1`/`I3` HTTP/stream handlers |
| [`internal/security/`](../../internal/security/) | `0600` `stepup.key` management, HMAC-SHA256 lease verification (`pane_id` + `pane_generation` + TTL, plus `session.create`, `session.delete`, and `pane.create`), single-writer takeover locks, and takeover audit log |
| [`internal/herdr/`](../../internal/herdr/) | Single-runtime multi-session `herdr-core` (`hc`) adapter, non-starting `AF_UNIX` JSON-RPC 2.0 session discovery, native workspace grouping, `[C]`/`c-` metadata, `OSC 7501` parser, and `I5` `context_refs` correlation |
| [`internal/tide/`](../../internal/tide/) | `tide.contract/v1`, `tide.doctor/v1`, `tide.error/v1`, and build-embedded `tide-tree-sha256/v1` skill digest |
| [`skills/use-airlock/`](../../skills/use-airlock/) | Distributed Agent Skill (`SKILL.md` + `references/`) bound by `tide-tree-sha256/v1` |
