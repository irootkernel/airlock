# Airlock

**Airlock** (`airlock`) is a Mac-local Unix domain socket (`UDS`) terminal bridge daemon and CLI that connects live multi-session **`herdr-core` (`hc 0.1.23+`)** runtimes, workspaces, and panes to the **Gul** Aquarium Cockpit with strict lifecycle isolation and step-up security boundaries.

Like a submarine airlock separating the inner control room (`Gul`) from the outer working environment (`herdr-core` terminals), `airlock` lets operators browse named sessions (`default`, `ops`, etc. in `running` or `stopped` state), create/park/purge non-`default` sessions, observe **`OSC 7501`** agent pane states (`idle`, `working`, `blocked`, `done`, `error`, `unknown`) correlated via **`I5` `context_refs`**, perform step-up-authenticated human takeover, and open detached background panes—without coupling `hc` lifecycles to `Gul` restarts, depending on `tether`, opening any TCP port, or exposing an MCP server (`0` MCP).

> Korean overview: [`README.ko.md`](README.ko.md) | Maintainer documentation index: [`docs/README.md`](docs/README.md)

## Key Capabilities

- **Zero External Ports, Closed 4-Field Envelope & Independent Daemon Boundary (Gul `D53`):** Listens exclusively on `${AIRLOCK_HOME:-${ROOT_KERNEL_HOME:-~/.root-kernel}/airlock}/run/airlock.sock` (`mode 0600`, ~`51` bytes <= macOS `103`-byte `sun_path` limit, `peer_check: "uid"`). Emits strict closed 4-field `airlock.envelope/v1` (`schema`, `ok`, `data`, `request_id`) and operates independently from `tether` (which may optionally query read-only `GET /api/v1/panes/core%3A<session>%3A<addr>` with zero `Aquarium-*` headers to honor `data.pane.takeover.locked`).
- **Single-Runtime Multi-Session `herdr-core` Bridge & Env Scrubbing (`ADR-0003`, `ADR-0058`):** Discovers `${XDG_STATE_HOME:-~/.local/state}/herdr-core/<name>/` via non-starting `AF_UNIX` JSON-RPC 2.0 `hello` -> `server.status` probes (`default` always synthesized with `is_default: true, deletable: false`), never auto-starts stopped sessions on reads, strips `AQUARIUM_CONTEXT`, `HC_SOCKET`, `HC_SESSION`, `HC_TERMINAL_*`, and `HERDR_*` before invoking `hc` with per-session `HC_SESSION=<name>`, and maps native directories without a `workspace_roots` gate. When stopped, `airlock doctor` makes zero writes and reports `status: "ready", service_state: "stopped"` (`exit 0`).
- **Session/Workspace Hierarchy + `OSC 7501` & `I5` `context_refs` Observability:** Exposes `sessions.list`, `workspaces.list` (`core:<session>:ws_<12hex>` groupings), and filtered `panes.list` (`?session_id=&workspace_id=&context_ref=&state=`) alongside `[C]`/`c-` agent metadata (`display_name`, `agent_pane`, `herdr_space`, `herdr_tab`) and `aq:git:{repo,worktree}` correlation refs.
- **Daemon-Enforced Step-Up Security for Session Lifecycle, Takeover & `pane.create`:** Permits `Aquarium-Actor: user` exclusively and defaults to read-only `pane.watch`. Requires `<AIRLOCK_HOME>/run/stepup.key` (`0600`, `32` bytes, `<= 300s` TTL) HMAC-SHA256 tokens bound to `(pane_id, pane_generation)` for single-writer takeover (`hc keys` / `hc send --force`; `422 TARGET_INCOMPATIBLE` on unsupported CLI resize), 1:1 to `session.create` / `session.delete` (`park`/`purge`, unconditional `403 DEFAULT_SESSION_PROTECTED` for `default`/`core:default`/`default.sock`, `409 SESSION_NOT_EMPTY` without `force`), and 1:1 to `pane.create` (`background` via `hc run --bg --outlive-parent --no-parent`, `409 SESSION_STOPPED` when stopped). Writes redacted `0600` `logs/takeover-audit.jsonl` (`500 AUDIT_WRITE_FAILED` on session-audit write failure).
- **Native `TIDE v1.0` (`TIDE-CLI` & `TIDE-1`) Conformance (`0` MCP):** Implements unified `version` (`herdr-core-sessions/v1`), `doctor`, 3-key `config` (`scrollback_lines`, `remote_terminal_enabled`, `audit_retention_days`), `daemon`, `context`, and `global`-scope `clean` surfaces plus `skills/use-airlock` (`tide-tree-sha256/v1`).

## CLI & Daemon Surface (`v0.1.0`)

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

# Multi-session herdr-core correlation context & global-scope artifact cleanup (preserves config.yaml)
airlock context [--json]
airlock clean (--older-than <Nd> | --all) [--dry-run] [--json]
```

## Development Quickstart

Prerequisites: Go `1.27.5+`, Git `2.39+`, and Python `3.11+` with `pytest` and `ruff` for black-box E2E and link checks (pinned in [`mise.toml`](mise.toml)).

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
