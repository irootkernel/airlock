# Airlock

**Airlock** (`airlock`) is a Mac-local Unix domain socket (`UDS`) terminal bridge daemon and CLI that connects live **`herdr-tui` (`herdr`)** and **`herdr-core` (`hc`)** sessions, workspaces, tabs, and panes to the **Gul** Aquarium Cockpit with strict lifecycle isolation and step-up security boundaries.

Like a submarine airlock separating the inner control room (`Gul`) from the outer working environment (`herdr` terminals), `airlock` lets operators browse named `herdr` sessions (such as `rk-aquarium`, `rk-product`, and `core:default`), observe **`OSC 7501`** agent pane states (`idle`, `working`, `blocked`, `done`, `error`, `unknown`) correlated via **`I5` `context_refs`**, perform step-up-authenticated human takeover, and open new user-authorized panes—without coupling `herdr` lifecycles to `Gul` restarts, depending on `tether`, opening any TCP port, or exposing an MCP server (`0` MCP).

> Korean overview: [`README.ko.md`](README.ko.md) | Maintainer documentation index: [`docs/README.md`](docs/README.md)

## Key Capabilities

- **Zero External Ports, Independent Daemon Boundary & Single-Gateway Alignment (Gul `D53`):** Listens exclusively on `${AIRLOCK_HOME:-${ROOT_KERNEL_HOME:-~/.root-kernel}/airlock}/run/airlock.sock` (`mode 0600`, ~`51` bytes <= macOS `103`-byte `sun_path` limit, `peer_check: "uid"`). Operates independently from `tether` (which may optionally query read-only `GET /api/v1/panes/{pane_id}` advisory lock state when `airlock.sock` is present).
- **Non-Destructive Dual-Runtime `herdr` Bridge & Absence-Never-Blocks (`ADR-0058`):** Wraps running `herdr-tui` (`herdr 0.9.5+`) and `herdr-core` (`hc 0.1.23+`) sessions non-invasively under collision-free canonical `<runtime>:<session>:...` identifiers (`tui:<session>:<pane>`, `core:<session>:<addr>`) using `herdr`'s native session, workspace (`worktree`), and pane (`foreground_cwd` / `foreground.cwd`) project mappings directly—with zero redundant `workspace_roots` configuration gate. When stopped, `airlock doctor` makes zero filesystem writes and reports `status: "ready", service_state: "stopped"` (`exit 0`).
- **Workspace Hierarchy + `OSC 7501` & `I5` `context_refs` Observability:** Exposes `sessions.list`, `workspaces.list` (including `herdr-tui` `tabs[]` and `worktree` repository/checkout mappings plus `core:<session>:ws_<12hex>` groupings), and filtered `panes.list` (`?runtime=&session_id=&workspace_id=&context_ref=&state=`) alongside `aq:git:{repo,worktree}` correlation refs so operators can pinpoint `blocked` worker panes immediately.
- **Daemon-Enforced Step-Up Security for Takeover & User `pane.create`:** Permits `Aquarium-Actor: user` exclusively and defaults to read-only `pane.watch`. Interactive takeover (`pane.takeover.acquire`, `pane.input`, `pane.resize`) requires short-lived `v1.<payload>.<sig>` HMAC-SHA256 tokens signed with `<AIRLOCK_HOME>/run/stepup.key` (`0600`, `32` bytes, `<= 300s` TTL) bound to `(pane_id, pane_generation)` with single-writer leases and immediate expiry revocation preserving `herdr`. User pane creation (`POST /api/v1/panes`, `idempotency: "none"`) requires `operation: "pane.create"` tokens bound 1:1 to `(session_id, workspace_id, target_pane_id, mode, cwd, command)` with anchored `cwd` inheritance validation, in-memory one-time `nonce` consumption, non-focused TUI `--no-focus` / detached `hc run --bg --outlive-parent --no-parent` execution, and redacted `0600` `logs/takeover-audit.jsonl` records.
- **Native `TIDE v1.0` (`TIDE-CLI` & `TIDE-1`) Conformance (`0` MCP):** Implements unified `version`, `doctor`, 3-key `config` (`scrollback_lines`, `remote_terminal_enabled`, `audit_retention_days`), `daemon`, `context`, and `global`-scope `clean` surfaces plus `skills/use-airlock` (`tide-tree-sha256/v1`).

## CLI & Daemon Surface (`v0.2.0`)

```bash
# TIDE-CLI & TIDE-1 introspection (zero writes)
airlock version [--json | --contract --json]
airlock doctor [--json | --contract --json]

# User-global 3-key configuration (<AIRLOCK_HOME>/config.yaml, mode 0600)
airlock config <show | init | reset [--yes | --dry-run]> [--json]

# Unified local UDS daemon lifecycle (strips AQUARIUM_CONTEXT per Gul D13)
airlock daemon run
airlock daemon status [--json]
airlock daemon start | stop | restart [--json]

# Dual-runtime correlation context & global-scope runtime artifact maintenance (preserves config.yaml)
airlock context [--json]
airlock clean (--older-than <Nd> | --all) [--dry-run] [--json]
```

## Development Quickstart

Prerequisites: Go `1.27.1+`, Git `2.39+`, and Python `3.11+` with `pytest` and `ruff` for black-box E2E and link checks (pinned in [`mise.toml`](mise.toml)).

```bash
make test-prepare   # Read-only formatting, vet, and Markdown link/#anchor checks
make test           # Full local gate: prepare -> unit -> int -> e2e
make test-deploy    # Deploy-tier TIDE v1.0 conformance & multi-client UDS stress gate
make gen            # Recompute embedded skills/use-airlock tide-tree-sha256/v1 digest
make build          # Build static ./bin/airlock
```

See [`TESTING.md`](TESTING.md) for the test pyramid contract and [`docs/README.md`](docs/README.md) for full architecture, security specifications, operations runbooks, ADRs, and roadmap details.

## License

[MIT License](LICENSE) — Copyright (c) 2026 Root Kernel.
