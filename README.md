# Airlock

**Airlock** (`airlock`) is a Mac-local Unix domain socket (`UDS`) terminal bridge daemon and CLI that connects live **`herdr` / `herdr-core` (`hc`)** sessions and panes to the **Gul** Aquarium Cockpit with strict lifecycle isolation and step-up security boundaries.

Like a submarine airlock separating the inner control room (`Gul`) from the outer working environment (`herdr` terminals), `airlock` lets operators observe **`OSC 7501`** agent pane states (`idle`, `working`, `blocked`, `done`, `error`, `unknown`) correlated via **`I5` `context_refs`** and perform step-up-authenticated human takeover—without coupling `herdr` session lifecycles to `Gul` restarts, opening any TCP port, or exposing an MCP server (`0` MCP).

> Korean overview: [`README.ko.md`](README.ko.md) | Maintainer documentation index: [`docs/README.md`](docs/README.md)

## Key Capabilities

- **Zero External Ports & Single-Gateway Alignment (Gul `D53`):** Listens exclusively on `~/.root-kernel/airlock/run/airlock.sock` (`mode 0600`, ~`51` bytes <= macOS `103`-byte `sun_path` limit, `peer_check: "uid"`). `Gul` remains the sole UI and external Tailnet HTTPS gateway.
- **Session Persistence & Absence-Never-Blocks (`ADR-0058`):** Does not reinvent `/dev/ptmx`; wraps existing `herdr` / `hc` sessions so restarting `Gul` or `airlock` never kills running agent terminals. When stopped, `airlock doctor` reports `status: "ready", service_state: "stopped"` (`exit 0`).
- **Scoped `OSC 7501` + `I5` `context_refs` Observability:** Exposes only registered workspace panes and agent-allocated panes (`hc` / `--subagent-pane`) alongside `aq:podway:session:*`, `aq:sorage:channel:*`, and `aq:aquarium:epic:*` metadata so operators can pinpoint `blocked` worker panes immediately.
- **Daemon-Enforced Step-Up Takeover Security:** Defaults to read-only `pane.watch`. Interactive `pane.input` / `pane.resize` requires a short-lived HMAC token signed with `~/.root-kernel/airlock/run/stepup.key` (`0600`, bound to `pane_id` + `pane_generation` + 5-minute `expires_at`), enforces single-writer takeover locks with zero reconnect keystroke replay, and revokes input streams immediately on expiry while leaving `herdr` running.
- **Native `TIDE-CLI` & `TIDE-1` Conformance (`0` MCP):** Implements unified `version`, `doctor`, and `daemon <run|start|stop|restart|status>` surfaces plus `skills/use-airlock` (`tide-tree-sha256/v1`).

## Planned CLI & Daemon Surface (`v0.1.0`)

```bash
# TIDE-CLI & TIDE-1 introspection
airlock version [--json | --contract --json]
airlock doctor [--json | --contract --json]

# TIDE-CLI unified local UDS daemon lifecycle
airlock daemon run
airlock daemon status [--json]
airlock daemon start | stop | restart

# Correlation context & local artifact maintenance
airlock context [--json]
airlock clean [--dry-run] [--json]
```

## Development Quickstart

Prerequisites: Go `1.27.1+`, Git `2.39+`, and Python `3.11+` with `pytest` and `ruff` for black-box E2E and link checks (pinned in [`mise.toml`](mise.toml)).

```bash
make test-prepare   # Read-only formatting, vet, and Markdown link/#anchor checks
make test           # Full local gate: prepare -> unit -> int -> e2e
make build          # Build ./bin/airlock
```

See [`TESTING.md`](TESTING.md) for the test pyramid contract and [`docs/README.md`](docs/README.md) for full architecture, security specifications, operations runbooks, ADRs, and roadmap details.

## License

[MIT License](LICENSE) — Copyright (c) 2026 Root Kernel.
