---
name: use-airlock
description: "Inspect Airlock local UDS terminal bridge readiness, service_state, effective config, OSC 7501 pane correlation refs, and user-authorized daemon lifecycle commands connecting Gul Cockpit to herdr/hc sessions."
---

# Use Airlock

`airlock` is an optional Mac-local Unix domain socket (`UDS`) bridge daemon (`${AIRLOCK_HOME:-${ROOT_KERNEL_HOME:-~/.root-kernel}/airlock}/run/airlock.sock`, `mode 0600`, `0` MCP) connecting **Gul** Cockpit to live **`herdr` / `herdr-core` (`hc`)** agent terminal panes.

## Safe Read-Only Diagnostics (Plan-Mode Safe)

```bash
airlock version
airlock version --json
airlock version --contract --json
airlock doctor [--json | --contract --json]
airlock config show [--json]
airlock daemon status [--json]
airlock context [--json]
airlock clean --all --dry-run [--json]
```

- `airlock version --json` emits bare SemVer (`{"name":"airlock","version":"0.1.0"}`); `airlock version --contract --json` succeeds under zero-access conditions and emits `tide.contract/v1` (`surfaces.service.transport: "uds"`, `surfaces.mcp.supported: false`, `surfaces.receipt.supported: false`, `surfaces.clean.scopes: ["global"]`, `surfaces.config.supported: true`).
- When the daemon is stopped, `airlock doctor` makes zero filesystem writes and reports `status: "ready"` with `service_state: "stopped"` (`exit 0`). Absence or a stopped daemon never blocks Aquarium workflows.
- `airlock context [--json]` inspects scoped `herdr` / `hc` panes (`OSC 7501` process states and `I5` `aq:*` `context_refs`) via the running UDS daemon or a non-starting `hc ls --json` fallback, correlating optional caller `AQUARIUM_CONTEXT`.

## Separate Approval Boundaries

- Mutating host state (`airlock config init|reset`, `airlock daemon start|stop|restart`, `airlock clean (--older-than <Nd> | --all)`) modifies user-local files or service state under `<AIRLOCK_HOME>` and requires explicit user authorization.
- `airlock clean` operates at `global` scope only (rejects `-C` / `--target` with `exit 2` `INVALID_USAGE`), requires `--all` or `--older-than <Nd>`, and always preserves `<AIRLOCK_HOME>/config.yaml`.
- Starting, stopping, or restarting `airlock` (or revoking an expired step-up takeover lease) never spawns, restarts, or terminates underlying `herdr` / `hc` terminal panes, and `airlock daemon` always strips inherited `AQUARIUM_CONTEXT` (`Gul D13`).
- Never read `<AIRLOCK_HOME>/run/stepup.key` directly or echo HMAC secrets or `stepup_token` strings into logs or chat.

## References

- CLI & daemon subcommands and JSON envelopes: [`references/commands.md`](references/commands.md)
- UDS `I1`/`I2`/`I3` endpoints, `stepup.key` security boundaries, and `OSC 7501` / `I5` rules: [`references/security-and-osc7501.md`](references/security-and-osc7501.md)
