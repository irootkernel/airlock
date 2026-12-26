# Airlock CLI and Daemon Commands

Flags (`--json`, `--contract`, `--dry-run`, `--yes`, `--all`, `--older-than <Nd>`) are option-position independent. Exit codes follow `TIDE-CLI`: `0` = success/ready/degraded, `1` = operational or health failure (`doctor` `"blocked"`), `2` = invalid usage or refused overwrite (`tide.error/v1` on `stdout` when `--json` is active, otherwise `airlock: <message>` on `stderr`).

| Command | Flags | Output Schema | Notes |
| --- | --- | --- | --- |
| `airlock version` | `[--json]` or `[--contract --json]` | `airlock v0.1.0` / `{"name":"airlock","version":"0.1.0"}` / `tide.contract/v1` | Zero writes, zero home/network reads (`--contract` requires `--json`; includes `herdr-core-sessions/v1`) |
| `airlock doctor` | `[--json]` or `[--contract --json]` | `TIDE-CLI` text / `tide.doctor/v1` | Read-only; `target` is `{"kind":"none","root":null}` (rejects `-C`/`--target`); probes `hc` (`AIRLOCK_HC_BIN`) non-invasively; `service_state` is `"running"` or `"stopped"` |
| `airlock config` | `<show \| init \| reset [--yes \| --dry-run]> [--json]` | 3-key flat YAML / `airlock.envelope/v1` | Manages `scrollback_lines`, `remote_terminal_enabled`, and `audit_retention_days` (silently ignoring legacy `workspace_roots` on read); `show` is read-only; `init` exits `2` if present; `reset` requires `--yes` or `--dry-run` |
| `airlock daemon run` | — | Foreground daemon stderr logs | Acquires `flock` on `run/airlock.lock`, strips `AQUARIUM_CONTEXT`, ensures `instance_id` & `32`-byte `0600` `stepup.key`, binds `0600` `run/airlock.sock` |
| `airlock daemon status` | `[--json]` | 1-line text / `airlock.envelope/v1` | Read-only liveness check (`exit 0` whether `running` or `stopped`) |
| `airlock daemon start` / `stop` / `restart` | `[--json]` | 1-line text / `airlock.envelope/v1` | Idempotent background daemon control; requires explicit user approval on host and never signals `hc` sessions |
| `airlock context` | `[--json]` | Text list / `airlock.envelope/v1` | Read-only `OSC 7501` + `I5` `context_refs` correlation across running `herdr-core` (`core:*`) panes without starting stopped sessions (`exit 0` even when stopped) |
| `airlock clean` | `(--older-than <Nd> \| --all) [--dry-run] [--json]` | 1-line text / `airlock.envelope/v1` (`tide.error/v1` on invalid usage with `--json`) | Global-only scope (rejects `-C`/`--target` with `exit 2`); prunes audit archives & dead sockets while preserving `config.yaml` |
