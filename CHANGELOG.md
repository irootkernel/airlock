# Changelog

All notable release changes to **Airlock** (`airlock` CLI/UDS daemon and paired `$use-airlock` skill) are recorded in this file.

## v0.1.0 - Unreleased

### Planned Initial Release (`Phase 1-B` MVP)

- **Mac-Local `Gul ↔ Herdr` UDS Terminal Bridge Daemon (`airlock`)**: Single static Go binary (`darwin/arm64`) exposing `Gul Aquarium Interface Set v1` (`I1`/`I2`/`I3`/`I5`) over `~/.root-kernel/airlock/run/airlock.sock` (`mode 0600`, `peer_check: "uid"`, zero TCP/external ports) while keeping `herdr` / `herdr-core` (`hc`) session lifecycles completely decoupled from `Gul` restarts.
- **`OSC 7501` Process State & `I5` `context_refs` Relay**: Real-time pane metadata projection (`idle`, `working`, `blocked`, `done`, `error`, `unknown` + `aq:*` correlation refs) scoped strictly to registered workspace panes and agent-allocated panes.
- **Daemon-Side Step-Up Defense-in-Depth**: Read-only `pane.watch` default, `~/.root-kernel/airlock/run/stepup.key` (`0600`) local HMAC short-lived takeover token verification (`pane_id` + `pane_generation` + `expires_at`), single-writer exclusive takeover locking, immediate stream revocation on expiry without killing `herdr` sessions, and `remote_terminal_enabled: false` default.
- **`TIDE-CLI` & `TIDE-1` Native Support (`0` MCP)**: Unified `version` (`--contract --json`), `doctor` (`--contract --json` separating `status: "ready"` from `service_state: "running" | "stopped"`), `daemon <run|start|stop|restart|status>`, and paired `skills/use-airlock` (`tide-tree-sha256/v1`).
