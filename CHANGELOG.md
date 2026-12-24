# Changelog

All notable release changes to **Airlock** (`airlock` CLI/UDS daemon and paired `$use-airlock` skill) are recorded in this file.

## v0.2.0 - Unreleased

### Added

- **Non-Destructive `herdr-tui` (`herdr 0.9.5+`, Protocol 22) Multi-Session Adapter & Dual-Runtime Router (`EPIC-005`, `EPIC-006`)**: Discovers active named `herdr-tui` sessions (such as `rk-aquarium` and `rk-product`) via `herdr session list --json` and `api snapshot` alongside `herdr-core` (`hc 0.1.23+`) sessions under collision-free canonical `<runtime>:<session>:...` identifiers (`<= 128` chars, preserving legacy bare `<addr>` lookup compatibility for `tether` read-only `takeover.locked` checks), projects `session -> workspace -> tab -> pane` hierarchies and `WorkspaceInfo.worktree` `aq:git:{repo,worktree}` `I5` `context_refs`, and supports `recent-unwrapped` scrollback `pane.watch`, non-newline `pane send-text` / `pane send-keys` takeover input, and `terminal session control --takeover` resize.
- **Workspace Hierarchy Discovery & `stepup.key`-Verified User `pane.create` (`EPIC-007`)**: Exposes `GET /api/v1/workspaces` (`workspaces.list`), `?runtime=&session_id=&workspace_id=` filtering on `GET /api/v1/panes`, and strictly user-only (`Aquarium-Actor: user`) `POST /api/v1/panes` (`pane.create`, `idempotency: "none"`) requiring short-lived (`<= 300s`) `operation: "pane.create"` HMAC tokens bound 1:1 to `(session_id, workspace_id, target_pane_id, normalized_mode, cwd, command)`, anchored live `cwd` inheritance + canonical directory validation, in-memory one-time `nonce` consumption, non-focused TUI creation (`--no-focus`) or detached `hc run --bg --outlive-parent --no-parent` spawning, and redacted `pane_created` entries in `takeover-audit.jsonl`.

### Changed

- **Native `herdr` Project Mapping & `hc 0.1.23+` Live Compatibility (`EPIC-005`)**: Removed the redundant `workspace_roots` configuration/scoping gate (`config.yaml` retains only `scrollback_lines`, `remote_terminal_enabled`, and `audit_retention_days` while silently ignoring legacy `v0.1.0` `workspace_roots` keys on disk), updated `herdr-core` discovery to prefer `foreground.cwd` over launch `cwd` and project `core:<session>:ws_<12hex>` workspaces, routed `hc` takeover input through `hc keys` and `hc send --force` (unblocking `blocked` dialog responses), replaced non-existent `hc resize` calls with `422 TARGET_INCOMPATIBLE`, and extended `airlock doctor` / `airlock context` / `skills/use-airlock` to dual-runtime inspection.

## v0.1.0 - 2026-12-24

### Added

- **Mac-Local `Gul ↔ Herdr` UDS Terminal Bridge Daemon (`airlock`)**: Single static Go binary (`darwin/arm64`, `CGO_ENABLED=0`) exposing `Gul Aquarium Interface Set v1` (`Rev 1.7.0`, `I1`/`I2`/`I3`/`I5`) over `${AIRLOCK_HOME:-${ROOT_KERNEL_HOME:-~/.root-kernel}/airlock}/run/airlock.sock` (`mode 0600`, `LOCAL_PEERCRED` `peer_check: "uid"`, `Host: localhost`, zero TCP/external ports) while keeping `herdr` / `herdr-core` (`hc`) session lifecycles completely decoupled from `Gul` and `airlock` restarts.
- **Non-Starting `herdr-core` (`hc`) Bridge, `OSC 7501` State Machine, and `I5` `context_refs` Relay**: Non-invasive discovery of registered-workspace (`realpath(cwd)`) and agent-allocated (`subagent_pane` / `aq:*`) panes with deterministic `pane_generation` fencing, `OSC 7501` status projection (`idle`, `working`, `blocked`, `done`, `error`, `unknown`), cached `aq:git:{repo,worktree}` SHA-256 derivation, and `airlock context [--json]`.
- **Daemon-Side `stepup.key` HMAC Takeover Security**: Read-only NDJSON `pane.watch` default, `<AIRLOCK_HOME>/run/stepup.key` (`0600`, `32` CSPRNG bytes) `v1.<payload>.<sig>` HMAC-SHA256 verification (`pane_id` + `pane_generation` + `<= 300s` TTL + `<= 5s` skew), single-writer takeover exclusivity (`force_preempt` requiring newer `issued_at`), immediate expiry revocation leaving `herdr` running, `remote_terminal_enabled: false` default, and `byte_count`-only `0600` `logs/takeover-audit.jsonl`.
- **`TIDE v1.0` (`TIDE-CLI`, `TIDE-1A`, `TIDE-1B`) Native Conformance (`0` MCP)**: Option-position-independent `version` (bare-SemVer `--json` and zero-access 6-surface `--contract --json`), zero-write `doctor` (`status: "ready"` vs. `service_state: "running" | "stopped"`), `config <show|init|reset>`, `daemon <run|start|stop|restart|status>` (with `Gul D13` `AQUARIUM_CONTEXT` stripping), `global`-scope `clean` (`--older-than <Nd> | --all`, preserving `config.yaml`), and paired `skills/use-airlock` (`tide-tree-sha256/v1`).
