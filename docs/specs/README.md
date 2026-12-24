# Specifications

This directory owns the maintainer-facing specifications for Airlock's Aquarium TO-BE (`First Impact` `v0.2.0`) & `TIDE v1.0` contracts, CLI and daemon lifecycle, Gul `I1`/`I2`/`I3`/`I5` (`Rev 1.7.0`) Unix domain socket operations, dual-runtime `herdr-tui` (`herdr`) + `herdr-core` (`hc`) & `OSC 7501` relay, and `stepup.key` HMAC takeover and user pane-creation defense-in-depth.

## Implementation Status (`v0.1.0` Shipped Baseline & `v0.2.0` Adopted Extensions)

- **`v0.1.0` baseline (`EPIC-001`–`EPIC-004`, `Completed`):** Implemented across `cmd/airlock`, `internal/{cli,config,daemon,herdr,security,tide,uds}`, and `skills/use-airlock` and verified by `make test` and `make test-deploy`.
- **`v0.2.0` dual-runtime & user pane-creation contracts (`EPIC-005`–`EPIC-007`, `Completed` in [`docs/roadmap/README.md`](../roadmap/README.md)):** Normative contracts for `workspace_roots` removal, canonical `<runtime>:<session>:...` addressing, `hc 0.1.23+` live compatibility (`foreground.cwd`, `hc keys` + `hc send --force`, `422 TARGET_INCOMPATIBLE` resize), `herdr-tui` (`0.9.5+`) multi-session/workspace discovery (`rk-aquarium`, `rk-product`), `workspaces.list`, and `stepup.key`-verified user `pane.create` implemented across `internal/{cli,config,herdr,security,uds}` and `skills/use-airlock`.

## Detailed Specifications

| Document | Scope |
| --- | --- |
| [Aquarium TO-BE (`First Impact`) & TIDE v1.0 wire reference](tide-and-aquarium-tobe.md) | Aquarium AS-IS vs. TO-BE (`v0.2.0`) `terminal-bridge` soft slot, independent `airlock` vs. `tether` daemon boundary, system-installed `tide` (`v0.1.0`) `tide check` CLI guide, complete `tide.contract/v1` / `tide.doctor/v1` / `tide.error/v1` schemas, `tide-tree-sha256/v1` byte framing + 4 official golden vectors, `airlock config` / `clean` rules, and 3-key `config.yaml` grammar (zero `workspace_roots`) |
| [CLI, daemon, and TIDE contract](cli-daemon-and-tide-contract.md) | `TIDE-CLI` command/output grammar (`version`, `doctor`, `daemon run\|start\|stop\|restart\|status`, `context`, `config show\|init\|reset`, `clean`), `< 103`-byte `AIRLOCK_HOME` rules, `airlock.envelope/v1`, dual-runtime `doctor`/`context` probes, and `0-MCP` boundary |
| [UDS operations, dual-runtime `herdr` adapters, and OSC 7501 / I5 relay](uds-operations-and-osc7501.md) | `~/.root-kernel/airlock/run/airlock.sock` `LOCAL_PEERCRED` transport, Gul `Rev 1.7.0` `aquarium.describe/v1` (`AQCB` digest vectors) & `aquarium.operation-manifest/v1` (`sessions.list`, `workspaces.list`, `panes.list`, `pane.status`, `pane.watch`, `pane.create`, takeover, `service.reload`), canonical `tui:`/`core:` addressing, `herdr-tui` (`0.9.5+`) & `hc` (`0.1.23+`) adapters, `OSC 7501` grammar, and `I5` `context_refs` project-ref vectors |
| [Step-up HMAC token, takeover, and pane-creation security](stepup-and-takeover-security.md) | Strict `Aquarium-Actor: user` boundary, read-only `pane.watch` default, `32`-byte `0600` `stepup.key` `v1.<payload>.<sig>` HMAC-SHA256 wire format for `(pane_id, pane_generation)` takeover and 1:1 `(operation: "pane.create", session_id, workspace_id, target_pane_id, mode, cwd, command)` creation (anchored `cwd` inheritance + one-time `nonce` consumption), single-writer takeover lease API, immediate expiry revocation preserving `herdr`, and redacted `0600` `takeover-audit.jsonl` |

## Exact Authorities

| Domain | Exact authority |
| --- | --- |
| Process entrypoint and exit status propagation | [`cmd/airlock/`](../../cmd/airlock/) and [`internal/cli/`](../../internal/cli/) |
| `~/.root-kernel/airlock` home layout and `config.yaml` loader | [`internal/config/`](../../internal/config/) |
| Foreground/background UDS daemon lifecycle and `flock` lock state | [`internal/daemon/`](../../internal/daemon/) |
| Gul `I1`/`I3` UDS HTTP/NDJSON server and `LOCAL_PEERCRED` UID verification | [`internal/uds/`](../../internal/uds/) |
| `stepup.key` HMAC verification, single-writer leases, and redacted audit logs | [`internal/security/`](../../internal/security/) |
| Dual-runtime `herdr-tui` (`herdr`) + `herdr-core` (`hc`) adapters, canonical addressing, `pane_generation`, and `OSC 7501` / `I5` relay | [`internal/herdr/`](../../internal/herdr/) |
| `TIDE v1.0` wire envelopes and `tide-tree-sha256/v1` skill digest | [`internal/tide/`](../../internal/tide/) |
| Paired Agent Skill instructions and operator references | [`skills/use-airlock/SKILL.md`](../../skills/use-airlock/SKILL.md) and [`skills/use-airlock/references/`](../../skills/use-airlock/references/) |
| Executable test stages and Gaori command mapping | [`Makefile`](../../Makefile), [`TESTING.md`](../../TESTING.md), and [`.gaori/tester.yaml`](../../.gaori/tester.yaml) |
