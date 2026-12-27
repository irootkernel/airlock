# Specifications

This directory owns the maintainer-facing specifications for Airlock's Aquarium TO-BE (`First Impact` `v0.2.0`) & `TIDE v1.0` contracts, CLI and daemon lifecycle, Gul `I1`/`I2`/`I3`/`I5` (`Rev 1.7.0`) Unix domain socket operations, single-runtime multi-session `herdr-core` (`hc 0.1.23+`) & `OSC 7501` relay, and `stepup.key` HMAC takeover, session lifecycle, and user pane-creation defense-in-depth.

## Implementation Status (`v0.1.0` Baseline & Multi-Session `herdr-core` Unification)

- **`v0.1.0` baseline (`EPIC-001`–`EPIC-007`, `Completed`):** Implemented core `TIDE v1.0`, UDS `I1`/`I2`/`I3`/`I5`, `workspace_roots` removal, `hc 0.1.23+` live compatibility, `workspaces.list`, and `stepup.key`-verified user `pane.create`.
- **Single-runtime `herdr-core` multi-session unification (`EPIC-008`, `ADR-0003`):** Retires `herdr-tui`, `AIRLOCK_HERDR_BIN`, `tui:*`, and `herdr-dual-runtime`; adds non-starting `AF_UNIX` JSON-RPC 2.0 session discovery, scrubbed per-session `HC_SESSION` execution, `session.create` / default-protected `session.delete` (`park`/`purge`), `13` UDS operations / `16` error codes (`herdr-core-sessions/v1`), `[C]`/`c-` agent metadata projection, and closed 4-field `airlock.envelope/v1` `tether` interop.

## Detailed Specifications

| Document | Scope |
| --- | --- |
| [Aquarium TO-BE (`First Impact`) & TIDE v1.0 wire reference](tide-and-aquarium-tobe.md) | Aquarium AS-IS vs. TO-BE (`v0.2.0`) `terminal-bridge` soft slot, independent `airlock` vs. `tether` daemon boundary, system-installed `tide` (`v0.1.0`) `tide check` CLI guide, complete `tide.contract/v1` / `tide.doctor/v1` / `tide.error/v1` schemas, `tide-tree-sha256/v1` byte framing + 4 official golden vectors, `airlock config` / `clean` rules, and 3-key `config.yaml` grammar (zero `workspace_roots`) |
| [CLI, daemon, and TIDE contract](cli-daemon-and-tide-contract.md) | `TIDE-CLI` command/output grammar (`version`, `doctor`, `daemon run\|start\|stop\|restart\|status`, `context`, `config show\|init\|reset`, `clean`), `< 103`-byte `AIRLOCK_HOME` rules, `airlock.envelope/v1`, single-runtime `herdr-core` `doctor`/`context` probes, and `0-MCP` boundary |
| [UDS operations, `herdr-core` multi-session adapter, and OSC 7501 / I5 relay](uds-operations-and-osc7501.md) | `~/.root-kernel/airlock/run/airlock.sock` `LOCAL_PEERCRED` transport, Gul `Rev 1.7.0` `aquarium.describe/v1` (`AQCB` digest vectors) & `aquarium.operation-manifest/v1` (`13` ops, `16` errors including `sessions.list`, `session.create`, `session.delete`, `workspaces.list`, `panes.list`, `pane.status`, `pane.watch`, `pane.create`, takeover, `service.reload`), canonical `core:` addressing, non-starting `AF_UNIX` probes, `OSC 7501` grammar, and `I5` `context_refs` project-ref vectors |
| [Step-up HMAC token, takeover, session lifecycle, and pane-creation security](stepup-and-takeover-security.md) | Strict `Aquarium-Actor: user` boundary, read-only `pane.watch` default, `32`-byte `0600` `stepup.key` `v1.<payload>.<sig>` HMAC-SHA256 wire format for takeover, `session.create`, default-protected `session.delete` (`park`/`purge`), and `pane.create` (one-time `nonce` consumption), single-writer takeover lease API, immediate expiry revocation preserving `hc`, and redacted `0600` `takeover-audit.jsonl` (`500 AUDIT_WRITE_FAILED` on session-audit write failure) |

## Exact Authorities

| Domain | Exact authority |
| --- | --- |
| Process entrypoint and exit status propagation | [`cmd/airlock/`](../../cmd/airlock/) and [`internal/cli/`](../../internal/cli/) |
| `~/.root-kernel/airlock` home layout and `config.yaml` loader | [`internal/config/`](../../internal/config/) |
| Foreground/background UDS daemon lifecycle and `flock` lock state | [`internal/daemon/`](../../internal/daemon/) |
| Gul `I1`/`I3` UDS HTTP/NDJSON server and `LOCAL_PEERCRED` UID verification | [`internal/uds/`](../../internal/uds/) |
| `stepup.key` HMAC verification, single-writer leases, and redacted audit logs | [`internal/security/`](../../internal/security/) |
| Single-runtime multi-session `herdr-core` (`hc`) adapter, canonical addressing, `pane_generation`, and `OSC 7501` / `I5` relay | [`internal/herdr/`](../../internal/herdr/) |
| `TIDE v1.0` wire envelopes and `tide-tree-sha256/v1` skill digest | [`internal/tide/`](../../internal/tide/) |
| Paired Agent Skill instructions and operator references | [`skills/use-airlock/SKILL.md`](../../skills/use-airlock/SKILL.md) and [`skills/use-airlock/references/`](../../skills/use-airlock/references/) |
| Executable test stages and Gaori command mapping | [`Makefile`](../../Makefile), [`TESTING.md`](../../TESTING.md), and [`.gaori/tester.yaml`](../../.gaori/tester.yaml) |
