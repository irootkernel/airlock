---
name: use-airlock
description: "Inspect Airlock local UDS terminal bridge readiness, service_state, effective config, OSC 7501 pane correlation refs, and user-authorized daemon lifecycle commands connecting Gul Cockpit to herdr/hc sessions."
---

# Use Airlock

`airlock` is an optional Mac-local Unix domain socket (`UDS`) bridge daemon (`~/.root-kernel/airlock/run/airlock.sock`, `mode 0600`, `0` MCP) connecting **Gul** Cockpit to live **`herdr` / `herdr-core` (`hc`)** agent terminal panes.

## Safe Read-Only Diagnostics (Plan-Mode Safe)

```bash
airlock version
airlock version --json
airlock version --contract --json
airlock doctor --contract --json
airlock config show [--json]
airlock daemon status [--json]
airlock context [--json]
airlock clean --all --dry-run [--json]
```

- `airlock version --json` emits bare SemVer (`{"name":"airlock","version":"0.1.0"}`).
- When the daemon is not running, `airlock doctor` makes zero filesystem writes and reports `status: "ready"` with `service_state: "stopped"` (`exit 0`). Absence or a stopped daemon never blocks Aquarium workflows.

## Separate Approval Boundaries

- Mutating host state (`airlock config init|reset`, `airlock daemon start|stop|restart`, `airlock clean (--older-than <Nd> | --all)`) modifies user-local files or service state under `${AIRLOCK_HOME:-${ROOT_KERNEL_HOME:-~/.root-kernel}/airlock}` and requires explicit user authorization (`airlock clean` operates at `global` scope only, rejects `-C`/`--target`, and always preserves `config.yaml`).
- Restarting `airlock` or revoking a step-up takeover lease never terminates underlying `herdr` / `hc` terminal panes.
- Never read `~/.root-kernel/airlock/run/stepup.key` directly or echo HMAC secrets into logs or chat.

## References

- CLI & daemon subcommands: [`references/commands.md`](references/commands.md)
- UDS security boundaries & `OSC 7501` / `I5` metadata rules: [`references/security-and-osc7501.md`](references/security-and-osc7501.md)
