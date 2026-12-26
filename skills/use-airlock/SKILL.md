---
name: use-airlock
description: "Inspect Airlock single-runtime herdr-core multi-session UDS terminal bridge readiness, service_state, 3-key config, canonical core: OSC 7501 & I5 pane correlation refs, and user-authorized daemon lifecycle commands connecting Gul Cockpit to herdr-core (hc) sessions."
---

# Use Airlock

`airlock` is an optional Mac-local Unix domain socket (`UDS`) bridge daemon (`${AIRLOCK_HOME:-${ROOT_KERNEL_HOME:-~/.root-kernel}/airlock}/run/airlock.sock`, `mode 0600`, `0` MCP, independent of `tether`) connecting **Gul** Cockpit to live multi-session **`herdr-core` (`hc 0.1.23+`)** terminal sessions, workspaces, and panes.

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

- `airlock version --json` emits bare SemVer (`{"name":"airlock","version":"0.1.0"}`); `airlock version --contract --json` succeeds under zero-access conditions and emits `tide.contract/v1` (`surfaces.service.transport: "uds"`, `surfaces.mcp.supported: false`, `surfaces.receipt.supported: false`, `surfaces.clean.scopes: ["global"]`, `surfaces.config.supported: true`, capability `herdr-core-sessions/v1`).
- When the daemon is stopped, `airlock doctor` makes zero filesystem writes and reports `status: "ready"` with `service_state: "stopped"` (`exit 0`). `herdr.cli_probe` inspects `hc` (`AIRLOCK_HC_BIN`) non-invasively without starting any session daemon.
- `airlock context [--json]` inspects live `herdr-core` (`core:<session>:<addr>`) panes (`OSC 7501` states, `[C]` / `c-` agent metadata, and `I5` `aq:*` `context_refs`) via the running UDS daemon or a non-starting `AF_UNIX` session discovery fallback, trusting `herdr-core`'s native directory/repository mappings directly without any `workspace_roots` config gate.

## Separate Approval Boundaries

- Mutating host state (`airlock config init|reset`, `airlock daemon start|stop|restart`, `airlock clean (--older-than <Nd> | --all)`) modifies user-local files or service state under `<AIRLOCK_HOME>` and requires explicit user authorization.
- `airlock clean` operates at `global` scope only (rejects `-C` / `--target` with `exit 2` `INVALID_USAGE`), requires `--all` or `--older-than <Nd>`, and always preserves `<AIRLOCK_HOME>/config.yaml`.
- All UDS mutations permit `Aquarium-Actor: user` exclusively (never `agent`). `session.create`, `session.delete`, `pane.create`, `pane.takeover.acquire`, `pane.input`, and `pane.resize` require short-lived `<AIRLOCK_HOME>/run/stepup.key` HMAC tokens; `pane.takeover.release` matches `lease_id` or `Aquarium-Principal-Ref`, and local-only `service.reload` (`remote: false`) uses `LOCAL_PEERCRED` same-UID checks without HMAC. `default` (`core:default`, `default.sock`) is unconditionally protected from deletion (`403 DEFAULT_SESSION_PROTECTED`). Starting, stopping, or restarting `airlock` (or revoking an expired takeover lease) never spawns, restarts, or terminates underlying `hc` sessions or panes, and `airlock` strips inherited `AQUARIUM_CONTEXT`, `HC_SOCKET`, `HC_SESSION`, `HC_TERMINAL_*`, and `HERDR_*` before invoking `hc` with per-session `HC_SESSION=<name>`.
- Never read `<AIRLOCK_HOME>/run/stepup.key` directly or echo HMAC secrets or `stepup_token` strings into logs or chat.

## References

- CLI & daemon subcommands and JSON envelopes: [`references/commands.md`](references/commands.md)
- Single-runtime `herdr-core` UDS `I1`/`I2`/`I3` endpoints, `stepup.key` takeover, `session.create`/`delete`, `pane.create` security boundaries, and `OSC 7501` / `I5` rules: [`references/security-and-osc7501.md`](references/security-and-osc7501.md)
