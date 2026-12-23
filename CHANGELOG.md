# Changelog

All notable release changes to **Airlock** (`airlock` CLI/UDS daemon and paired `$use-airlock` skill) are recorded in this file.

## v0.1.0 - Unreleased

### Added

- **Mac-Local `Gul ↔ Herdr` UDS Terminal Bridge Daemon (`airlock`)**: Single static Go binary (`darwin/arm64`, `CGO_ENABLED=0`) exposing `Gul Aquarium Interface Set v1` (`Rev 1.7.0`, `I1`/`I2`/`I3`/`I5`) over `${AIRLOCK_HOME:-${ROOT_KERNEL_HOME:-~/.root-kernel}/airlock}/run/airlock.sock` (`mode 0600`, `LOCAL_PEERCRED` `peer_check: "uid"`, `Host: localhost`, zero TCP/external ports) while keeping `herdr` / `herdr-core` (`hc`) session lifecycles completely decoupled from `Gul` and `airlock` restarts.
- **Non-Starting `herdr-core` (`hc`) Bridge, `OSC 7501` State Machine, and `I5` `context_refs` Relay**: Non-invasive discovery of registered-workspace (`realpath(cwd)`) and agent-allocated (`subagent_pane` / `aq:*`) panes with deterministic `pane_generation` fencing, `OSC 7501` status projection (`idle`, `working`, `blocked`, `done`, `error`, `unknown`), cached `aq:git:{repo,worktree}` SHA-256 derivation, and `airlock context [--json]`.
- **Daemon-Side `stepup.key` HMAC Takeover Security**: Read-only NDJSON `pane.watch` default, `<AIRLOCK_HOME>/run/stepup.key` (`0600`, `32` CSPRNG bytes) `v1.<payload>.<sig>` HMAC-SHA256 verification (`pane_id` + `pane_generation` + `<= 300s` TTL + `<= 5s` skew), single-writer takeover exclusivity (`force_preempt` requiring newer `issued_at`), immediate expiry revocation leaving `herdr` running, `remote_terminal_enabled: false` default, and `byte_count`-only `0600` `logs/takeover-audit.jsonl`.
- **`TIDE v1.0` (`TIDE-CLI`, `TIDE-1A`, `TIDE-1B`) Native Conformance (`0` MCP)**: Option-position-independent `version` (bare-SemVer `--json` and zero-access 6-surface `--contract --json`), zero-write `doctor` (`status: "ready"` vs. `service_state: "running" | "stopped"`), `config <show|init|reset>`, `daemon <run|start|stop|restart|status>` (with `Gul D13` `AQUARIUM_CONTEXT` stripping), `global`-scope `clean` (`--older-than <Nd> | --all`, preserving `config.yaml`), and paired `skills/use-airlock` (`tide-tree-sha256/v1`).
