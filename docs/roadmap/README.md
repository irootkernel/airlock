# Airlock Roadmap

This file alone owns Airlock's adopted epic and task identity, ordering, dependencies, lifecycle vocabulary, and current delivery status. Linked work dossiers in [`docs/todo/`](../todo/README.md) own temporary detailed implementation scope and acceptance criteria without becoming a second status authority.

## Identity Contract

- Epic IDs match `EPIC-[0-9]{3,}` and task IDs match `TASK-[0-9]{3,}`.
- Epic and task sequences are independent and monotonic in this roadmap namespace (including any future `archive/README.md`).
- Task numbering never restarts per epic, and no number is reused after deletion, deferral, completion, archival, or cancellation.
- IDs do not encode execution order; task tables and explicit `Depends On` fields define order.
- `EPIC-000` is the reserved standing home for independent tasks outside numbered delivery epics.

## Lifecycle

| Status | Meaning |
| --- | --- |
| Planned | Adopted but implementation has not started |
| In Progress | Implementation is active |
| In Review | Implementation is complete and acceptance evidence is under review |
| Completed | The work unit passed explicit acceptance and closeout |
| Deferred | Adopted work is intentionally postponed with a named re-entry condition |
| Cancelled | Adopted work is withdrawn; its ID and decision remain reserved |
| Blocked | Progress cannot continue until a named condition changes |

Epic status is independent of child task status. Completing every child task does not complete an epic without explicit epic acceptance. `EPIC-000` stays `In Progress` permanently.

## Epic Summary

| Epic | Title | Status |
| --- | --- | --- |
| EPIC-000 | Independent tasks | In Progress |
| EPIC-001 | Establish TIDE-CLI/TIDE-1 surface, ~/.root-kernel/airlock home, daemon lifecycle, and Ginkgo/pytest harness | Completed |
| EPIC-002 | Implement herdr-core (hc) / herdr session bridge, workspace pane scoping, OSC 7501, and I5 context_refs relay | Completed |
| EPIC-003 | Implement Gul I1/I3 UDS endpoints, read-only pane.watch, and daemon-side stepup.key HMAC takeover security | Completed |
| EPIC-004 | Finalize paired use-airlock skill, UDS/fake-hc qualification, and v0.1.0 release readiness | Completed |
| EPIC-005 | Remove workspace_roots gate, reconcile hc 0.1.23+ runtime compatibility, and introduce canonical multi-runtime pane addressing | Completed |
| EPIC-006 | Implement non-destructive herdr-tui (0.9.5+) multi-session, workspace, tab, and pane adapter | Completed |
| EPIC-007 | Expose workspaces.list hierarchy discovery and stepup.key-verified user pane.create across herdr-tui and herdr-core | Completed |
| EPIC-008 | Retire herdr-tui and unify on multi-session herdr-core (hc) lifecycle management | Completed |

## EPIC-000: Independent Tasks

**Status:** `In Progress`

`EPIC-000` groups standalone tasks with independent scope and acceptance. Its status remains `In Progress` permanently; deliver member tasks individually without epic-wide closeout.

| Task | Title | Summary | Status | Depends On |
| --- | --- | --- | --- | --- |
| TASK-001 | Bootstrap repository environment, canonical 8-role `docs/` tree, and walking-skeleton `Makefile` | Establish root `AGENTS.md`, `TESTING.md` (`aquarium-test-contract/v2`), `.gaori/tester.yaml`, `.mulgae/config.yaml` (`security` required), `config.template.yaml`, `docs/` 8-role structure (including UDS daemon runbook), directory `AGENTS.md` guides, and read-only `make test-prepare`. | Completed | — |
| TASK-011 | Refactor Clean Architecture layer boundaries, coalesce `pane.watch` polling fan-out, and split UDS handlers | Decouple `internal/herdr` from `daemon`/`tide`, unify UDS read-only client transport in `internal/daemon`, coalesce `WatchHub` polling to 1 upstream poller per watched pane, split `internal/uds` into `manifest.go`/`stream.go`/`server.go`, and add `make gen` (`//go:generate`) skill digest automation. | Completed | TASK-010 |

## EPIC-001: Establish TIDE-CLI/TIDE-1 Surface, ~/.root-kernel/airlock Home, Daemon Lifecycle, and Ginkgo/pytest Harness

**Status:** `Completed`

**Target Release:** `v0.1.0`

**Depends On:** None

Build the Go `1.27.5` CLI and daemon supervision foundation (`cmd/airlock`, `internal/cli`, `internal/config`, `internal/daemon`, `internal/tide`) conforming to [`docs/specs/tide-and-aquarium-tobe.md`](../specs/tide-and-aquarium-tobe.md), pin Ginkgo v2 + Gomega, implement `airlock version` (bare-SemVer `--json` and 6-surface `--contract --json` with embedded `tide-tree-sha256/v1`), `airlock doctor` (zero-write probe, `status` vs. `service_state: "running" | "stopped"`), `airlock config <show|init|reset>`, `airlock daemon <run|start|stop|restart|status>` (with `Gul D13` `AQUARIUM_CONTEXT` stripping), `airlock clean` (`global`-only scope), and `< 103`-byte `AIRLOCK_HOME` UDS path guards.

**Canonical Outcomes:** [`docs/specs/cli-daemon-and-tide-contract.md`](../specs/cli-daemon-and-tide-contract.md), [`docs/specs/tide-and-aquarium-tobe.md`](../specs/tide-and-aquarium-tobe.md), [`TESTING.md`](../../TESTING.md)

| Task | Title | Summary | Status | Depends On |
| --- | --- | --- | --- | --- |
| TASK-002 | Implement `TIDE-CLI` `version`, `doctor` (`service_state`), `config`, and `tide-tree-sha256/v1` skill digest | Deliver bare-SemVer `version --json`, 6-surface zero-access `version --contract --json` (`surfaces.service: uds`, `0` MCP), zero-write `doctor` (`tide.doctor/v1`), `config show/init/reset`, and `< 103`-byte `~/.root-kernel/airlock` home/permission validation. | Completed | TASK-001 |
| TASK-003 | Implement `airlock daemon <run/start/stop/restart/status>` and `airlock clean` (`global` scope) | Build foreground/background UDS lifecycle management (`flock`, `D13` `AQUARIUM_CONTEXT` stripping, graceful signal drain) and `global`-scope `clean` (`--older-than <Nd>` or `--all`, preserving `config.yaml`) leaving external processes untouched. | Completed | TASK-002 |
| TASK-004 | Establish Ginkgo v2 + Gomega (`-race`) unit/int suites and Python `pytest` E2E harness | Pin `ginkgo/v2` and `gomega`, add 1x-compiled fake `hc` integration helper (`AIRLOCK_HC_BIN`) and `AIRLOCK_TEST_INSTALLED_BINARY` E2E tests, and pass `make test`. | Completed | TASK-002; TASK-003 |

## EPIC-002: Implement herdr-core (hc) / herdr Session Bridge, Workspace Pane Scoping, OSC 7501, and I5 context_refs Relay

**Status:** `Completed`

**Target Release:** `v0.1.0`

**Depends On:** EPIC-001

Implement `internal/herdr` to discover active `herdr-core` (`hc`) panes without owning their lifecycle, enforce the initial `v0.1.0` registered-workspace & agent-allocated pane allowlist, track deterministic `pane_generation`, parse `OSC 7501` states (`idle`, `working`, `blocked`, `done`, `error`, `unknown`), and correlate `I5` `context_refs[]` (`airlock context`).

**Canonical Outcomes:** [`docs/specs/uds-operations-and-osc7501.md`](../specs/uds-operations-and-osc7501.md)

| Task | Title | Summary | Status | Depends On |
| --- | --- | --- | --- | --- |
| TASK-005 | Build non-starting `herdr-core` (`hc`) session/pane discovery adapter and `pane_generation` tracker | Query local `hc` sessions non-invasively, derive deterministic `pane_generation` fencing against ID/program reuse, and enforce `v0.1.0` registered-workspace / `subagent_pane` allowlisting. | Completed | TASK-004 |
| TASK-006 | Implement `OSC 7501` status state machine and `I5` `context_refs` metadata projection | Parse `OSC 7501` transitions and `aq:*` correlation refs (verified against `Gul §7.3` vectors) strictly as untrusted observation metadata and expose `airlock context [--json]`. | Completed | TASK-005 |

## EPIC-003: Implement Gul I1/I3 UDS Endpoints, Read-Only pane.watch, and Daemon-Side stepup.key HMAC Takeover Security

**Status:** `Completed`

**Target Release:** `v0.1.0`

**Depends On:** EPIC-002

Deliver the `0600` UDS server (`internal/uds`, `LOCAL_PEERCRED` same-UID guard, `Host: localhost`), Gul `Rev 1.7.0` `I1`/`I2`/`I3` discovery endpoints (`/aquarium/v1/describe`, `/aquarium/v1/operations`), bounded NDJSON read-only `pane.watch`, and `internal/security` (`32`-byte `0600` `stepup.key` `v1.<payload>.<sig>` HMAC-SHA256 verification, single-writer takeover lease, immediate expiry revocation, zero keystroke replay, and redacted `0600` takeover audit log).

**Canonical Outcomes:** [`docs/specs/uds-operations-and-osc7501.md`](../specs/uds-operations-and-osc7501.md), [`docs/specs/stepup-and-takeover-security.md`](../specs/stepup-and-takeover-security.md)

| Task | Title | Summary | Status | Depends On |
| --- | --- | --- | --- | --- |
| TASK-007 | Implement `0600` UDS listener, `LOCAL_PEERCRED` UID verification, and Gul `I1`/`I2`/`I3` endpoints | Serve `/aquarium/v1/describe` (`AQCB` digest), `/aquarium/v1/operations` (closed `class` & `action_class`), `sessions.list`, `panes.list`, `pane.status`, and bounded read-only `pane.watch` NDJSON streams. | Completed | TASK-005; TASK-006 |
| TASK-008 | Implement `stepup.key` HMAC takeover verification, single-writer lease, and expiry revocation | Enforce `pane_id` + `pane_generation` + `<= 300s` HMAC validation on `pane.takeover.acquire` / `pane.input` / `pane.resize`, single-writer preemption rules, `remote_terminal_enabled: false` default, and `byte_count`-only `0600` audit logging while preserving `herdr` panes on revocation. | Completed | TASK-007 |

## EPIC-004: Finalize Paired use-airlock Skill, UDS/Fake-hc Qualification, and v0.1.0 Release Readiness

**Status:** `Completed`

**Target Release:** `v0.1.0`

**Depends On:** EPIC-003

Reconcile `skills/use-airlock/` against shipped CLI/daemon envelopes, enroll system-installed `tide` (`v0.1.0`) `TMPDIR=/tmp tide check ./bin/airlock --cli --source-root .` and `hc` compatibility scenarios in `make test-deploy`, and prepare `v0.1.0` release artifacts ready for Aquarium `tool-catalog.json` (`terminal-bridge` soft slot) and post-`INIT-08` Gul `E35+` docking.

**Canonical Outcomes:** [`skills/use-airlock/SKILL.md`](../../skills/use-airlock/SKILL.md), [`docs/ops/release-policy.md`](../ops/release-policy.md), [`CHANGELOG.md`](../../CHANGELOG.md)

| Task | Title | Summary | Status | Depends On |
| --- | --- | --- | --- | --- |
| TASK-009 | Finalize `skills/use-airlock`, embedded `tide-tree-sha256/v1` parity, and `make test-deploy` `tide check` gates | Sync `SKILL.md` (`< 10,000` B) and `references/*.md`, enroll `TMPDIR=/tmp tide check ./bin/airlock --cli --source-root .` and multi-client UDS takeover race/revocation stress checks in `make test-deploy`. | Completed | TASK-008 |
| TASK-010 | Reconcile `CHANGELOG.md`, bilingual READMEs, and `darwin/arm64` static `v0.1.0` release gates | Pass `make test` and `make test-deploy` on `AIRLOCK_TEST_INSTALLED_BINARY` static builds and prepare `v0.1.0` candidate handoff. | Completed | TASK-009 |

## EPIC-005: Remove workspace_roots Gate, Reconcile hc 0.1.23+ Runtime Compatibility, and Introduce Canonical Multi-Runtime Pane Addressing

**Status:** `Completed`

**Target Release:** `v0.1.0`

**Depends On:** EPIC-004

Keep `airlock` independent of `tether`, remove the redundant `workspace_roots` configuration/scoping gate (`internal/config`, `internal/herdr/scope.go`) so all `herdr`-managed sessions, workspaces, and panes are bridged directly from `herdr`'s own project mappings, introduce collision-free canonical `<runtime>:<session>:...` identifiers (`core:<session>:<addr>`, `tui:<session>:<workspace>:<pane>`), and reconcile `internal/herdr/client.go` with live host `hc 0.1.23+` behavior (`foreground.cwd`, `hc keys` + `hc send --force` for `blocked` dialogs, and `422 TARGET_INCOMPATIBLE` removal of non-existent `hc resize` CLI calls).

**Target Specifications:** [`docs/specs/uds-operations-and-osc7501.md`](../specs/uds-operations-and-osc7501.md), [`docs/specs/tide-and-aquarium-tobe.md`](../specs/tide-and-aquarium-tobe.md)

| Task | Title | Summary | Status | Depends On |
| --- | --- | --- | --- | --- |
| TASK-012 | Remove `workspace_roots` config and pane-scoping gate across `config`, `herdr`, `uds`, and `cli` | Delete `internal/herdr/scope.go` (`scope_test.go`), remove `WorkspaceRoots` from `config.Config` and `FormatYAML` (gracefully ignoring legacy `workspace_roots` lines when reading pre-existing `config.yaml` files), and bridge all `herdr`-managed terminals directly. | Completed | TASK-011 |
| TASK-013 | Introduce canonical `<runtime>:<session>:...` session, workspace, and pane addressing and `RuntimeRouter` | Implement `internal/herdr/address.go` (`core:<session>:<addr>`, `tui:<session>:<ws>:<pane>`, `128`-char ceiling) and `RuntimeRouter` merging active `herdr-tui` and `herdr-core` backends while remaining compatible with `tether` advisory `GET /api/v1/panes/{pane_id}` lock checks. | Completed | TASK-012 |
| TASK-014 | Reconcile `herdr-core` (`hc 0.1.23+`) input, `foreground.cwd`, `HC_SESSION`, and unsupported CLI resize handling | Prefer `foreground.cwd` over launch `cwd`, route control/navigation keystrokes through `hc keys` and text lines through `hc send --force` (unblocking `blocked` dialog takeover), remove non-existent `hc resize` CLI invocations from `ExecClient` and `fakehc` (`422 TARGET_INCOMPATIBLE`), and project `cwd`/repo-derived `core:<session>:ws_<hash>` workspaces. | Completed | TASK-013 |

## EPIC-006: Implement Non-Destructive herdr-tui (0.9.5+) Multi-Session, Workspace, Tab, and Pane Adapter

**Status:** `Completed`

**Target Release:** `v0.1.0`

**Depends On:** EPIC-005

Add a non-destructive `herdr-tui` (`herdr 0.9.5+`, protocol 22, `AIRLOCK_HERDR_BIN` seam) adapter discovering named TUI sessions (such as `rk-aquarium` and `rk-product`) via `herdr session list --json`, projecting `SessionSnapshot` (`api snapshot`) `session -> workspace -> tab -> pane` topology and `WorkspaceWorktreeInfo` (`repo_root`, `checkout_path`) into `I5` `context_refs`, mapping `AgentStatus` and PTY `OSC 7501` states, and supporting read-only `pane.watch` plus step-up takeover input and resize on existing TUI panes.

**Target Specifications:** [`docs/specs/uds-operations-and-osc7501.md`](../specs/uds-operations-and-osc7501.md)

| Task | Title | Summary | Status | Depends On |
| --- | --- | --- | --- | --- |
| TASK-015 | Implement `herdr-tui` (`herdr`) session, workspace/tab/pane snapshot, `worktree`, and `OSC 7501` discovery adapter | Discover active named TUI sessions (`herdr session list --json`), query `herdr --session <name> api snapshot` with invasive lifecycle commands blocked, derive `aq:git:{repo,worktree}` from `WorkspaceInfo.worktree` and `PaneInfo.foreground_cwd`/`cwd`, and normalize `AgentStatus` + `OSC 7501` metadata. | Completed | TASK-013 |
| TASK-016 | Wire `herdr-tui` existing-pane scrollback watch, step-up input/resize, and deterministic `fakeherdr` test double | Implement TUI scrollback reads (`pane read --source recent-unwrapped`), takeover key/text relay (`pane send-keys` / `pane send-text` and `terminal session control --takeover`), resize, and state-file-backed `tests/integration/fakeherdr` multi-session (`rk-aquarium`, `rk-product`) tests. | Completed | TASK-015 |

## EPIC-007: Expose workspaces.list Hierarchy Discovery and stepup.key-Verified User pane.create Across herdr-tui and herdr-core

**Status:** `Completed`

**Target Release:** `v0.1.0`

**Depends On:** EPIC-005; EPIC-006

Extend Airlock's strictly user-only (`Aquarium-Actor: user`) Gul `I1`/`I3` UDS surface with `GET /api/v1/workspaces` (`workspaces.list`), runtime/session/workspace query filtering on `GET /api/v1/panes`, and `stepup.key`-authenticated `POST /api/v1/panes` (`pane.create`) enabling operators to open new panes inside selected `herdr-tui` sessions/workspaces (`pane split --no-focus`, `tab create`, `workspace create`) or `herdr-core` sessions (`hc run --bg --outlive-parent --no-parent`) while preserving `0-MCP`, `stepup.key` defense-in-depth, and `tide check` conformance.

**Target Specifications:** [`docs/specs/uds-operations-and-osc7501.md`](../specs/uds-operations-and-osc7501.md), [`docs/specs/stepup-and-takeover-security.md`](../specs/stepup-and-takeover-security.md), [`docs/specs/cli-daemon-and-tide-contract.md`](../specs/cli-daemon-and-tide-contract.md)

| Task | Title | Summary | Status | Depends On |
| --- | --- | --- | --- | --- |
| TASK-017 | Extend `airlock.stepup/v1` HMAC verifier and `takeover-audit.jsonl` for user-only `pane.create` target binding | Add `VerifyCreate` enforcing `operation == "pane.create"` bound 1:1 to `(session_id, workspace_id, target_pane_id, mode, cwd, command)` within the `<= 300s` TTL ceiling with in-memory one-time `nonce` consumption, rejecting cross-operation or mismatched-field replay, preserving `Aquarium-Actor: user` exclusivity, and logging redacted `pane_created` events to `takeover-audit.jsonl`. | Completed | TASK-014; TASK-016 |
| TASK-018 | Serve `workspaces.list`, filtered `panes.list`, and `pane.create` UDS operations, update `doctor`/`context`/skill, and pass `tide check` | Expose `GET /api/v1/workspaces`, `?runtime=&session_id=&workspace_id=` on `GET /api/v1/panes`, and `POST /api/v1/panes` (`idempotency: "none"` with anchored `cwd` inheritance & canonical directory validation; reconcile lost responses via `sessions.list`/`panes.list`), update `AQCB` digest, dual-runtime `airlock doctor` & `airlock context`, `README*.md`, and `skills/use-airlock` (`make gen`), and pass `make test` + `make test-deploy`. | Completed | TASK-017 |

## EPIC-008: Retire `herdr-tui` and Unify on Multi-Session `herdr-core` (`hc`) Lifecycle Management

**Status:** `Completed`

**Target Release:** `v0.1.0`

**Depends On:** EPIC-005; EPIC-007

Retire legacy `herdr-tui` (`internal/herdr/{tui_bridge,tui_client}.go`, `tests/integration/fakeherdr/`, and `tui:*` addressing) across Airlock and unify on single-runtime `herdr-core` (`hc 0.1.23+`) multi-session lifecycle management over Mac-local UDS (`~/.root-kernel/airlock/run/airlock.sock`): non-starting `AF_UNIX` JSON-RPC 2.0 (`hello` -> `server.status`) `sessions.list` discovery of `running` and `stopped` sessions (`is_default`, `deletable`), per-session `HC_SESSION=<session>` routing across all pane operations with `HC_SOCKET`/`HC_TERMINAL_*`/`AQUARIUM_CONTEXT`/`HERDR_*` scrubbed, `stepup.key`-authenticated `POST /api/v1/sessions` (`session.create`, `class: "action"`, `HC_SESSION=<name> hc server start --json`), `stepup.key`-authenticated `DELETE /api/v1/sessions/{session_id}` (`session.delete`, `class: "destructive"`, enforcing an unconditional `403 DEFAULT_SESSION_PROTECTED` guard on `default`, `409 SESSION_NOT_EMPTY` unless `force: true`, and `park` vs. `purge`), `[C] <role>-<id>` projection from `hc` `c-<role>-<id>` names and `subagent_pane=1` labels, and `herdr-core-sessions/v1` (`TIDE-1A`) + `herdr-core-sessions` (`/aquarium/v1/describe`) advertisement for Airlock's consolidated single `v0.1.0` Sync Window 1 release.

**Canonical Outcomes:** [`docs/architecture-decision-records/0003-single-runtime-herdr-core-multi-session-lifecycle.md`](../architecture-decision-records/0003-single-runtime-herdr-core-multi-session-lifecycle.md), [`docs/specs/uds-operations-and-osc7501.md`](../specs/uds-operations-and-osc7501.md), [`docs/specs/stepup-and-takeover-security.md`](../specs/stepup-and-takeover-security.md), [`skills/use-airlock/SKILL.md`](../../skills/use-airlock/SKILL.md)

| Task | Title | Summary | Status | Depends On |
| --- | --- | --- | --- | --- |
| TASK-019 | Retire `herdr-tui` adapter/addressing and implement non-starting `AF_UNIX` multi-session `herdr-core` discovery & routing | Delete `internal/herdr/{tui_bridge,tui_bridge_test,tui_client}.go`, `tests/integration/fakeherdr/`, `AIRLOCK_HERDR_BIN`, and `tui:*` routing; standardize `core:<session>:...` identifiers and replace single-session `SessionName()` pinning in `ExecClient`/`Bridge` with per-call `HC_SESSION=<session>` routing (`HC_SOCKET`, `HC_TERMINAL_*`, `AQUARIUM_CONTEXT`, and `HERDR_*` scrubbed on every `hc` invocation); scan regular non-symlink session directories matching `^[a-z0-9][a-z0-9_-]{0,27}$` (`<= 103`-byte `<name>/<name>.sock` `sun_path` budget) under `${XDG_STATE_HOME:-~/.local/state}/herdr-core/` via non-starting `AF_UNIX` JSON-RPC 2.0 (`hello` -> `server.status`) probes reporting `running`/`stopped`, `is_default`, `deletable`, and `[C] <role>-<id>` metadata projected from `hc` `^c-` names and `subagent_pane=1` / `herdr.space` / `herdr.tab` labels across `sessions.list` and `airlock doctor`. | Completed | TASK-014; TASK-018 |
| TASK-020 | Extend `airlock.stepup/v1` HMAC verification and audit logging for `session.create` and `default`-protected `session.delete` | Add one-time `nonce` HMAC token verifiers (`<= 300s` TTL) binding `operation == "session.create"` to `session_name` (`^[a-z0-9][a-z0-9_-]{0,27}$` + `config.ValidateSocketPathBudget` `<= 103` B, forbidding `.`, `..`, and path separators) and `operation == "session.delete"` to `(session_id, mode, force)`, enforce the unconditional pre-check `403 DEFAULT_SESSION_PROTECTED` refusal on `default` / `core:default` / `default.sock`, and record redacted `session_created` / `session_deleted` audit events in `takeover-audit.jsonl`. | Completed | TASK-017; TASK-019 |
| TASK-021 | Serve `session.create` and `session.delete` UDS operations, align `core:<session>:...` pane routing, and refresh `describe` & `AQCB` manifests | Expose `POST /api/v1/sessions` (`class: "action"`, `409 SESSION_ALREADY_RUNNING`, scrubbed `HC_SESSION=<name> hc server start --json` + socket readiness verification) and `DELETE /api/v1/sessions/{session_id}` (`class: "destructive"`, `403 DEFAULT_SESSION_PROTECTED`, `409 SESSION_NOT_EMPTY` when `live_panes > 0 && !force`, scrubbed `HC_SESSION=<name> hc server stop --json`, `Lstat`-guarded `park`/`purge`), scope `runHC` safety guards to allow `server start` and non-`default` `server stop` solely through `stepup.key`-verified lifecycle calls (keeping `default` `stop` and `kill`/`rm`/`resize` blocked), route `pane.status`, `pane.watch`, `pane.takeover.*`, `pane.input`, and `pane.create` per target `core:<session>:<addr>` (requiring `running` sessions on `pane.create`, dropping `?runtime=` filters), and update `GET /aquarium/v1/describe` (`internal/uds/manifest.go` & `internal/daemon/daemon.go` `"herdr-dual-runtime"` -> `"herdr-core-sessions"`), `/aquarium/v1/operations` + `AQCB`, and `herdr-core-sessions/v1`. | Completed | TASK-019; TASK-020 |
| TASK-022 | Qualify multi-session `fakehc` suites, regenerate paired `use-airlock` skill, sync canonical specs/ops/architecture docs, and pass Make gates | Extend `fakehc` and `daemon_uds_test.go` / `test_cli_bootstrap.py` for multi-session `list`/`create`/`delete` (`default` protection, `HC_SOCKET` inheritance scrubbing, `SESSION_NOT_EMPTY`, `park`/`purge`, non-`default` `pane.status`/`watch`/`takeover`/`input`/`create`, and `tether` `GET /api/v1/panes/core:<session>:<addr>` lock checks), run `make gen` for `skills/use-airlock` `tide-tree-sha256/v1` parity, author `ADR-0003` (multi-session `herdr-core` lifecycle) and update `AGENTS.md` (`<= 12,288` B), `internal/AGENTS.md`, `TESTING.md`, `docs/architecture/README.md`, `docs/specs/*`, `docs/ops/README.md`, `docs/ops/daemon-and-socket-runbook.md`, `docs/ops/release-policy.md` (`M-12A` `Gul E36+`), `README*.md`, and `CHANGELOG.md`, and pass `make test` and `make test-deploy` (`tide check --cli`). | Completed | TASK-021 |
