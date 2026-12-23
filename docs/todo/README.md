# TODO Candidates and Roadmap Work Dossiers

This index owns **TO-BE** future epic-sized candidates that have not entered the roadmap and catalogs temporary execution dossiers referenced by adopted roadmap epics. [`docs/roadmap/README.md`](../roadmap/README.md) alone owns delivery IDs and lifecycle status.

## Adopted Roadmap Work Dossiers

| Dossier | Consumers | Scope Summary |
| --- | --- | --- |
| [TODO-AIRLOCK-V010-MVP.md](TODO-AIRLOCK-V010-MVP.md) | [`EPIC-001`](../roadmap/README.md#epic-001-establish-tide-clitide-1-surface-root-kernelairlock-home-daemon-lifecycle-and-ginkgopytest-harness), [`EPIC-002`](../roadmap/README.md#epic-002-implement-herdr-core-hc--herdr-session-bridge-workspace-pane-scoping-osc-7501-and-i5-context_refs-relay), [`EPIC-003`](../roadmap/README.md#epic-003-implement-gul-i1i3-uds-endpoints-read-only-panewatch-and-daemon-side-stepupkey-hmac-takeover-security), [`EPIC-004`](../roadmap/README.md#epic-004-finalize-paired-use-airlock-skill-udsfake-hc-qualification-and-v010-release-readiness) | Mac-local `Gul ↔ Herdr` UDS bridge daemon MVP (`airlock v0.1.0`): `TIDE-CLI`/`TIDE-1` (`service_state`), `~/.root-kernel/airlock/run/airlock.sock` (`0600`), `OSC 7501` + `I5` `context_refs`, `stepup.key` HMAC takeover security, and `skills/use-airlock`. Delete at `EPIC-004` closeout after promoting durable outcomes. |

## Unadopted TODO Candidates

### Post-`INIT-08` `Gul I3 v1.7` Bidirectional Stream Docking and Optional Remote Scrollback Redaction (`airlock v0.2.0`)

- **Problem & Goal:** Once `irootkernel/gul` completes `INIT-08` and ratifies its `Interface Set v1.7.0` bidirectional WebSocket/stream ADR (`Gul E35+`), align `airlock`'s stream framing, remote opt-in toggle (`remote_terminal_enabled`), scrollback byte ceilings, and environment/secret output redaction policies with `Gul`'s `xterm.js` Cockpit viewer.
- **Re-entry Condition:** Schedule only after `airlock v0.1.0` ships and `Gul INIT-08` + `Gul I3 v1.7` ADR are ratified.
