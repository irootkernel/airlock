---
name: use-airlock
description: "Inspect Airlock dual-runtime UDS terminal bridge readiness, service_state, 3-key config, canonical tui:/core: OSC 7501 & I5 pane correlation refs, and user-authorized daemon lifecycle commands connecting Gul Cockpit to herdr-tui (herdr) and herdr-core (hc) sessions."
---

# Use Airlock

`airlock` is an optional Mac-local Unix domain socket (`UDS`) bridge daemon (`${AIRLOCK_HOME:-${ROOT_KERNEL_HOME:-~/.root-kernel}/airlock}/run/airlock.sock`, `mode 0600`, `0` MCP, independent of `tether`) connecting **Gul** Cockpit to live **`herdr-tui` (`herdr`)** and **`herdr-core` (`hc`)** terminal sessions, workspaces, tabs, and panes.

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
- When the daemon is stopped, `airlock doctor` makes zero filesystem writes and reports `status: "ready"` with `service_state: "stopped"` (`exit 0`). `herdr.cli_probe` inspects both `herdr` (`AIRLOCK_HERDR_BIN`) and `hc` (`AIRLOCK_HC_BIN`) non-invasively.
- `airlock context [--json]` inspects live `herdr-tui` (`tui:<session>:<pane>`) and `herdr-core` (`core:<session>:<addr>`) panes (`OSC 7501` states and `I5` `aq:*` `context_refs`) via the running UDS daemon or a non-starting dual-runtime fallback, trusting `herdr`'s native session/workspace project mappings directly without any `workspace_roots` config gate.

## Separate Approval Boundaries

- Mutating host state (`airlock config init|reset`, `airlock daemon start|stop|restart`, `airlock clean (--older-than <Nd> | --all)`) modifies user-local files or service state under `<AIRLOCK_HOME>` and requires explicit user authorization.
- `airlock clean` operates at `global` scope only (rejects `-C` / `--target` with `exit 2` `INVALID_USAGE`), requires `--all` or `--older-than <Nd>`, and always preserves `<AIRLOCK_HOME>/config.yaml`.
- All UDS mutations (`pane.create`, `pane.takeover.acquire`, `pane.input`, `pane.resize`, `service.reload`) permit `Aquarium-Actor: user` exclusively (never `agent`) and require short-lived `<AIRLOCK_HOME>/run/stepup.key` HMAC tokens. Starting, stopping, or restarting `airlock` (or revoking an expired takeover lease) never spawns, restarts, or terminates underlying `herdr` / `hc` sessions or panes, and `airlock daemon` always strips inherited `AQUARIUM_CONTEXT` (`Gul D13`).
- Never read `<AIRLOCK_HOME>/run/stepup.key` directly or echo HMAC secrets or `stepup_token` strings into logs or chat.

## References

- CLI & daemon subcommands and JSON envelopes: [`references/commands.md`](references/commands.md)
- Dual-runtime UDS `I1`/`I2`/`I3` endpoints, `stepup.key` takeover & `pane.create` security boundaries, and `OSC 7501` / `I5` rules: [`references/security-and-osc7501.md`](references/security-and-osc7501.md)
