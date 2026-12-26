# TODO Candidates and Roadmap Work Dossiers

This index owns **TO-BE** future epic-sized candidates that have not entered the roadmap and catalogs temporary execution dossiers referenced by adopted roadmap epics. [`docs/roadmap/README.md`](../roadmap/README.md) alone owns delivery IDs and lifecycle status.

## Adopted Roadmap Work Dossiers

| Dossier | Consumers | Scope Summary |
| --- | --- | --- |
| [TODO-HERDR-CORE-MULTI-SESSION-UNIFICATION.md](TODO-HERDR-CORE-MULTI-SESSION-UNIFICATION.md) | [`EPIC-008`](../roadmap/README.md#epic-008-retire-herdr-tui-and-unify-on-multi-session-herdr-core-hc-lifecycle-management) | Retire `herdr-tui` (`tui_bridge.go`, `tui_client.go`, `tui:*`, `fakeherdr`) and unify `airlock v0.1.0` on single-runtime `herdr-core` (`hc 0.1.23+`) multi-session lifecycle management: non-starting `AF_UNIX` JSON-RPC `sessions.list` (`running`/`stopped`, `is_default`, `deletable`), `stepup.key`-authenticated `session.create` & `session.delete` (`403 DEFAULT_SESSION_PROTECTED` hard guard on `default`, `409 SESSION_NOT_EMPTY`, `park`/`purge`), `[C]` Space/Tab metadata projection, and `herdr-core-sessions/v1` `tide check` conformance. |

## Unadopted TODO Candidates

### Post-`M-11` `Gul E36+` Multi-Session `herdr-core` Cockpit Docking and Optional Remote Scrollback Redaction (`M-12A` atop `airlock v0.1.0`)

- **Problem & Goal:** Immediately after `First Impact` `M-11` (`Aquarium v0.2.0` host cutover migrating `Gul` `tool_registry.go` to `~/.root-kernel/<tool>/` and lifting `auth_budget.go` local/desktop rate & stream caps), dock `airlock v0.1.0` (`~/.root-kernel/airlock/run/airlock.sock`) with `Gul E36+` (`Interface Set v1.7.0` bidirectional stream/revocation ADR, `stepup.key` HMAC minting for `session.create` / `session.delete` / `pane.create` / `pane.takeover`, multi-session switcher UI with `default` lock badge, `[C]` Space/Tab navigation, and `xterm.js` watch/takeover) and finalize optional Tailnet `remote_terminal_enabled: true` scrollback byte ceilings and secret-output redaction guidance.
- **Re-entry Condition:** Schedule at `First Impact` `M-12A` once `airlock v0.1.0` ships in Sync Window 1 (`M-04`), enrolls in Wave 4B `tool-catalog.json` (`M-08`), and `M-11` `Gul` Stage A completes.
