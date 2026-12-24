# Airlock

**Airlock** (`airlock`) is a Mac-local Unix domain socket (`UDS`) terminal bridge daemon and CLI that connects live **`herdr` / `herdr-core` (`hc`)** sessions and panes to the **Gul** Aquarium Cockpit with strict lifecycle isolation and step-up security boundaries.

Like a submarine airlock separating the inner control room (`Gul`) from the outer working environment (`herdr` terminals), `airlock` lets operators observe **`OSC 7501`** agent pane states (`idle`, `working`, `blocked`, `done`, `error`, `unknown`) correlated via **`I5` `context_refs`** and perform step-up-authenticated human takeover—without coupling `herdr` session lifecycles to `Gul` restarts, opening any TCP port, or exposing an MCP server (`0` MCP).

> Korean overview: [`README.ko.md`](README.ko.md) | Maintainer documentation index: [`docs/README.md`](docs/README.md)

## Key Capabilities

- **Zero External Ports & Single-Gateway Alignment (Gul `D53`):** Listens exclusively on `${AIRLOCK_HOME:-${ROOT_KERNEL_HOME:-~/.root-kernel}/airlock}/run/airlock.sock` (`mode 0600`, ~`51` bytes <= macOS `103`-byte `sun_path` limit, `peer_check: "uid"`). `Gul` remains the sole UI and external Tailnet HTTPS gateway.
- **Session Persistence & Absence-Never-Blocks (`ADR-0058`):** Does not reinvent `/dev/ptmx`; wraps existing `herdr` / `hc` sessions non-invasively so restarting `Gul` or `airlock` never kills running agent terminals. When stopped, `airlock doctor` makes zero filesystem writes and reports `status: "ready", service_state: "stopped"` (`exit 0`).
- **Scoped `OSC 7501` + `I5` `context_refs` Observability:** Exposes only registered workspace panes (`workspace_roots`) and agent-allocated panes (`hc` `subagent_pane` / `aq:*`) alongside `aq:git:{repo,worktree}`, `aq:podway:session:*`, `aq:sorage:channel:*`, and `aq:aquarium:epic:*` metadata so operators can pinpoint `blocked` worker panes immediately.
- **Daemon-Enforced Step-Up Takeover Security:** Defaults to read-only `pane.watch`. Interactive `pane.input` / `pane.resize` requires a short-lived `v1.<payload>.<sig>` HMAC-SHA256 token signed with `<AIRLOCK_HOME>/run/stepup.key` (`0600`, `32` bytes, bound to `pane_id` + `pane_generation` + `<= 300s` `expires_at`), enforces single-writer takeover locks with zero reconnect keystroke replay, records `byte_count`-only entries in `0600` `logs/takeover-audit.jsonl`, and revokes input leases immediately on expiry while leaving `herdr` running.
- **Native `TIDE v1.0` (`TIDE-CLI` & `TIDE-1`) Conformance (`0` MCP):** Implements unified `version`, `doctor`, `config`, `daemon`, `context`, and `global`-scope `clean` surfaces plus `skills/use-airlock` (`tide-tree-sha256/v1`).

## CLI & Daemon Surface (`v0.1.0`)

```bash
# TIDE-CLI & TIDE-1 introspection (zero writes)
airlock version [--json | --contract --json]
airlock doctor [--json | --contract --json]

# User-global configuration (<AIRLOCK_HOME>/config.yaml, mode 0600)
airlock config <show | init | reset [--yes | --dry-run]> [--json]

# Unified local UDS daemon lifecycle (strips AQUARIUM_CONTEXT per Gul D13)
airlock daemon run
airlock daemon status [--json]
airlock daemon start | stop | restart [--json]

# Correlation context & global-scope runtime artifact maintenance (preserves config.yaml)
airlock context [--json]
airlock clean (--older-than <Nd> | --all) [--dry-run] [--json]
```

## Development Quickstart

Prerequisites: Go `1.27.1+`, Git `2.39+`, and Python `3.11+` with `pytest` and `ruff` for black-box E2E and link checks (pinned in [`mise.toml`](mise.toml)).

```bash
make test-prepare   # Read-only formatting, vet, and Markdown link/#anchor checks
make test           # Full local gate: prepare -> unit -> int -> e2e
make test-deploy    # Deploy-tier TIDE v1.0 conformance & multi-client UDS stress gate
make build          # Build static ./bin/airlock
```

See [`TESTING.md`](TESTING.md) for the test pyramid contract and [`docs/README.md`](docs/README.md) for full architecture, security specifications, operations runbooks, ADRs, and roadmap details.

## License

[MIT License](LICENSE) — Copyright (c) 2026 Root Kernel.
