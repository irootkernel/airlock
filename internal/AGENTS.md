# Core Daemon, Security, and Bridge Packages Guidance (`internal/`)

This directory guide covers Airlock's internal Go packages (`cli`, `config`, `daemon`, `uds`, `security`, `herdr`, `tide`). Repository-wide workflow, approval, commit-attribution, and release rules remain in root [`AGENTS.md`](../AGENTS.md).

## Package-to-Canonical-Document Map

| Package under `internal/` | Responsibility | Canonical Authorities |
| --- | --- | --- |
| `cli/` | `TIDE-CLI` option-position argument parsing and human/JSON rendering for `version`, `doctor`, `config`, `daemon`, `context`, and `clean` | [CLI, daemon, and TIDE contract](../docs/specs/cli-daemon-and-tide-contract.md), [Aquarium TO-BE & TIDE v1.0 reference](../docs/specs/tide-and-aquarium-tobe.md) |
| `config/` | `${AIRLOCK_HOME:-${ROOT_KERNEL_HOME:-~/.root-kernel}/airlock}` resolution, `< 103`-byte `sun_path` validation, and strict flat `config.yaml` loader (`show`/`init`/`reset`) | [Aquarium TO-BE & TIDE v1.0 reference](../docs/specs/tide-and-aquarium-tobe.md), [Operations](../docs/ops/README.md) |
| `daemon/` | Foreground/background daemon supervision, `flock` lockfile/PID hygiene, `Gul D13` `AQUARIUM_CONTEXT` stripping, signal handling, and stale-socket cleanup | [CLI, daemon, and TIDE contract](../docs/specs/cli-daemon-and-tide-contract.md#3-airlock-daemon), [Daemon runbook](../docs/ops/daemon-and-socket-runbook.md) |
| `uds/` | `0600` UDS server (`run/airlock.sock`), macOS `LOCAL_PEERCRED` same-UID verification, `Host: localhost`, and Gul `Rev 1.7.0` `I1`/`I2`/`I3` HTTP + NDJSON endpoints (`sessions.list`, `workspaces.list`, `panes.list`, `pane.status`, `pane.watch`, `pane.create`, takeover, `service.reload`) | [UDS operations and OSC 7501 relay](../docs/specs/uds-operations-and-osc7501.md), [ADR-0001](../docs/architecture-decision-records/0001-standalone-local-uds-bridge-over-embedded-gul-pty.md) |
| `security/` | `32`-byte `0600` `stepup.key` `v1.<payload>.<sig>` HMAC-SHA256 verification (`(pane_id, pane_generation)` takeover and 1:1 `(operation: "pane.create", session_id, workspace_id, target_pane_id, mode, cwd, command)` creation claims with one-time `nonce` consumption, `<= 300s` TTL), single-writer takeover leases, zero keystroke replay, and redacted `0600` takeover audit logs | [Step-up HMAC and takeover security](../docs/specs/stepup-and-takeover-security.md), [ADR-0002](../docs/architecture-decision-records/0002-daemon-enforced-stepup-hmac-and-zero-mcp.md) |
| `herdr/` | Dual-runtime `herdr-tui` (`herdr`, `AIRLOCK_HERDR_BIN`) + `herdr-core` (`hc`, `AIRLOCK_HC_BIN`) adapters, canonical `<runtime>:<session>:...` addressing, native project/workspace discovery (zero `workspace_roots` gate), `OSC 7501` parser, and `I5` `context_refs` correlation | [UDS operations and OSC 7501 relay](../docs/specs/uds-operations-and-osc7501.md#5-dual-runtime-herdr-tui--herdr-core-hc-adapters--osc-7501--i5-grammar) |
| `tide/` | `tide.contract/v1`, `tide.doctor/v1` (`service_state`), `tide.error/v1`, minimal raw-UTF-8 `QuoteJSON`, and build-embedded `tide-tree-sha256/v1` skill digest | [Aquarium TO-BE & TIDE v1.0 reference](../docs/specs/tide-and-aquarium-tobe.md) |

## Local Working Rules

- **Inject narrow `Clock` and `herdr` ports (`AQTEST-004`, `AQTEST-013`):** Never use `time.Sleep` to test 5-minute step-up lease expiration or stream revocation; drive deterministic transitions through an injected `Clock` interface.
- **Defense-in-depth invariance:** Permit only `Aquarium-Actor: user` mutations signed with `stepup.key` (never opening an `actor: agent` write path), never trust `OSC 7501` or `I5` `context_refs` payloads for authorization, bridge all `herdr`-managed sessions/workspaces natively without `workspace_roots` duplication, and never terminate or close underlying `herdr-tui` / `herdr-core` panes when `airlock` restarts or revokes a lease.
