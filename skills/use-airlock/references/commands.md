# Airlock CLI and Daemon Commands

| Command | Flags | Output Schema | Notes |
| --- | --- | --- | --- |
| `airlock version` | `[--json]` or `[--contract --json]` | `airlock v0.1.0` / bare SemVer `{"name":"airlock","version":"0.1.0"}` / `tide.contract/v1` | Zero writes, zero home/network reads (`--contract` requires `--json`) |
| `airlock doctor` | `[--json]` or `[--contract --json]` | `TIDE-CLI` text / `tide.doctor/v1` | Read-only; `target` is `{"kind":"none","root":null}` (rejects `-C`/`--target`); `service_state` is `"running"` or `"stopped"` |
| `airlock config` | `<show \| init \| reset> [--json]` | YAML or `airlock.envelope/v1` | `show` is read-only; `init` writes `<AIRLOCK_HOME>/config.yaml` (`0600`, exits `2` if present); `reset` restores defaults |
| `airlock daemon run` | — | Foreground daemon logs | Acquires `airlock.lock`, strips `AQUARIUM_CONTEXT`, binds `<AIRLOCK_HOME>/run/airlock.sock` (`0600`, zero TCP ports) |
| `airlock daemon status` | `[--json]` | 1-line text / `airlock.envelope/v1` | Read-only daemon liveness check (`exit 0` when running or stopped) |
| `airlock daemon start` / `stop` / `restart` | `[--json]` | Text / `airlock.envelope/v1` | Requires explicit user approval on host; never terminates `herdr` / `hc` |
| `airlock context` | `[--json]` | Text / `airlock.envelope/v1` | Read-only `OSC 7501` + `I5` `context_refs` correlation view across scoped `herdr` panes |
| `airlock clean` | `(--older-than <Nd> \| --all) [--dry-run] [--json]` | Text / `airlock.envelope/v1` (`tide.error/v1` on invalid usage with `--json`) | Global-only scope (rejects `-C`/`--target` with exit `2`); prunes audit archives & dead sockets while preserving `config.yaml` |
