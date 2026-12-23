# Specifications

This directory owns the **AS-IS** maintainer-facing specifications for Airlock's Aquarium TO-BE (`First Impact` `v0.2.0`) & `TIDE v1.0` contracts, CLI and daemon lifecycle, Gul `I1`/`I2`/`I3`/`I5` (`Rev 1.7.0`) Unix domain socket operations, `herdr-core` (`hc`) & `OSC 7501` relay, and `stepup.key` HMAC takeover defense-in-depth.

## Bootstrap Status Note

At initial repository bootstrap (`v0.1.0 - Unreleased`), only the walking-skeleton CLI entrypoint (`cmd/airlock`) and repository verification harness (`Makefile`, `scripts/check_markdown_links.py`) are executable; full daemon, UDS `I1`/`I3` handlers, `herdr-core` (`hc`) adapters, and HMAC step-up enforcement are scheduled in [`docs/roadmap/README.md`](../roadmap/README.md) (`EPIC-001`–`EPIC-004`) and frozen here as the self-contained authoritative contracts for blind-room `v0.1.0` delivery.

## Detailed Specifications

| Document | Scope |
| --- | --- |
| [Aquarium TO-BE (`First Impact`) & TIDE v1.0 wire reference](tide-and-aquarium-tobe.md) | Aquarium AS-IS vs. TO-BE (`v0.2.0`) `terminal-bridge` soft slot & post-`INIT-08` Gul docking, system-installed `tide` (`v0.1.0`) `tide check` CLI guide, complete `tide.contract/v1` / `tide.doctor/v1` / `tide.error/v1` schemas, `tide-tree-sha256/v1` byte framing + 4 official golden vectors, `airlock config` / `clean` rules, and `/config.yaml` grammar |
| [CLI, daemon, and TIDE contract](cli-daemon-and-tide-contract.md) | `TIDE-CLI` command/output grammar (`version`, `doctor`, `daemon run\|start\|stop\|restart\|status`, `context`, `config show\|init\|reset`, `clean`), `< 103`-byte `AIRLOCK_HOME` rules, `airlock.envelope/v1`, and `0-MCP` boundary |
| [UDS operations, `hc` adapter, and OSC 7501 / I5 relay](uds-operations-and-osc7501.md) | `~/.root-kernel/airlock/run/airlock.sock` `LOCAL_PEERCRED` transport, Gul `Rev 1.7.0` `aquarium.describe/v1` (`AQCB` digest vectors) & `aquarium.operation-manifest/v1` closed enums, `/api/v1/*` & `pane.watch` NDJSON framing, non-starting `hc` JSON adapter, `OSC 7501` grammar, and `I5` `context_refs` project-ref vectors |
| [Step-up HMAC token and takeover security](stepup-and-takeover-security.md) | Read-only `pane.watch` default, `32`-byte `0600` `stepup.key` `v1.<payload>.<sig>` HMAC-SHA256 wire format, single-writer takeover lease API, immediate expiry revocation preserving `herdr`, and redacted `0600` `takeover-audit.jsonl` |

## Exact Authorities

| Domain | Exact authority |
| --- | --- |
| Process entrypoint and exit status propagation | [`cmd/airlock/`](../../cmd/airlock/) and [`internal/cli/`](../../internal/cli/) |
| `~/.root-kernel/airlock` home layout and `config.yaml` loader | [`internal/config/`](../../internal/config/) |
| Foreground/background UDS daemon lifecycle and `flock` lock state | [`internal/daemon/`](../../internal/daemon/) |
| Gul `I1`/`I3` UDS HTTP/NDJSON server and `LOCAL_PEERCRED` UID verification | [`internal/uds/`](../../internal/uds/) |
| `stepup.key` HMAC verification, single-writer leases, and redacted audit logs | [`internal/security/`](../../internal/security/) |
| Non-starting `herdr-core` (`hc`) adapter, `pane_generation`, and `OSC 7501` / `I5` relay | [`internal/herdr/`](../../internal/herdr/) |
| `TIDE v1.0` wire envelopes and `tide-tree-sha256/v1` skill digest | [`internal/tide/`](../../internal/tide/) |
| Paired Agent Skill instructions and operator references | [`skills/use-airlock/SKILL.md`](../../skills/use-airlock/SKILL.md) and [`skills/use-airlock/references/`](../../skills/use-airlock/references/) |
| Executable test stages and Gaori command mapping | [`Makefile`](../../Makefile), [`TESTING.md`](../../TESTING.md), and [`.gaori/tester.yaml`](../../.gaori/tester.yaml) |
