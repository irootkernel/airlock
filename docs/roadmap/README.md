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

**Canonical Outcomes:** [`docs/specs/cli-daemon-and-tide-contract.md`](../specs/cli-daemon-and-tide-contract.md), [`docs/specs/tide-and-aquarium-tobe.md`](../specs/tide-and-aquarium-tobe.md), [`TESTING.md`](../../TESTING.md) ([execution dossier](../todo/TODO-AIRLOCK-V010-MVP.md))

| Task | Title | Summary | Status | Depends On |
| --- | --- | --- | --- | --- |
| TASK-002 | Implement `TIDE-CLI` `version`, `doctor` (`service_state`), `config`, and `tide-tree-sha256/v1` skill digest | Deliver bare-SemVer `version --json`, 6-surface zero-access `version --contract --json` (`surfaces.service: uds`, `0` MCP), zero-write `doctor` (`tide.doctor/v1`), `config <show|init|reset>`, and `< 103`-byte `~/.root-kernel/airlock` home/permission validation. | Completed | TASK-001 |
| TASK-003 | Implement `airlock daemon <run/start/stop/restart/status>` and `airlock clean` (`global` scope) | Build foreground/background UDS lifecycle management (`flock`, `D13` `AQUARIUM_CONTEXT` stripping, graceful signal drain) and `global`-scope `clean` (`--older-than <Nd> \| --all`, preserving `config.yaml`) leaving external processes untouched. | Completed | TASK-002 |
| TASK-004 | Establish Ginkgo v2 + Gomega (`-race`) unit/int suites and Python `pytest` E2E harness | Pin `ginkgo/v2` and `gomega`, add 1x-compiled fake `hc` integration helper (`AIRLOCK_HC_BIN`) and `AIRLOCK_TEST_INSTALLED_BINARY` E2E tests, and pass `make test`. | Completed | TASK-002; TASK-003 |

## EPIC-002: Implement herdr-core (hc) / herdr Session Bridge, Workspace Pane Scoping, OSC 7501, and I5 context_refs Relay

**Status:** `Completed`

**Target Release:** `v0.1.0`

**Depends On:** EPIC-001

Implement `internal/herdr` to discover active `herdr-core` (`hc`) and `herdr` panes without owning their lifecycle, enforce the registered-workspace & agent-allocated pane allowlist, track deterministic `pane_generation`, parse `OSC 7501` states (`idle`, `working`, `blocked`, `done`, `error`, `unknown`), and correlate `I5` `context_refs[]` (`airlock context`).

**Canonical Outcomes:** [`docs/specs/uds-operations-and-osc7501.md`](../specs/uds-operations-and-osc7501.md) ([execution dossier](../todo/TODO-AIRLOCK-V010-MVP.md))

| Task | Title | Summary | Status | Depends On |
| --- | --- | --- | --- | --- |
| TASK-005 | Build non-starting `herdr-core` (`hc`) session/pane discovery adapter and `pane_generation` tracker | Query local `hc` sessions non-invasively, derive deterministic `pane_generation` fencing against ID/program reuse, and enforce registered-workspace / `subagent_pane` allowlisting. | Completed | TASK-004 |
| TASK-006 | Implement `OSC 7501` status state machine and `I5` `context_refs` metadata projection | Parse `OSC 7501` transitions and `aq:*` correlation refs (verified against `Gul §7.3` vectors) strictly as untrusted observation metadata and expose `airlock context [--json]`. | Completed | TASK-005 |

## EPIC-003: Implement Gul I1/I3 UDS Endpoints, Read-Only pane.watch, and Daemon-Side stepup.key HMAC Takeover Security

**Status:** `Completed`

**Target Release:** `v0.1.0`

**Depends On:** EPIC-002

Deliver the `0600` UDS server (`internal/uds`, `LOCAL_PEERCRED` same-UID guard, `Host: localhost`), Gul `Rev 1.7.0` `I1`/`I2`/`I3` discovery endpoints (`/aquarium/v1/describe`, `/aquarium/v1/operations`), bounded NDJSON read-only `pane.watch`, and `internal/security` (`32`-byte `0600` `stepup.key` `v1.<payload>.<sig>` HMAC-SHA256 verification, single-writer takeover lease, immediate expiry revocation, zero keystroke replay, and redacted `0600` takeover audit log).

**Canonical Outcomes:** [`docs/specs/uds-operations-and-osc7501.md`](../specs/uds-operations-and-osc7501.md), [`docs/specs/stepup-and-takeover-security.md`](../specs/stepup-and-takeover-security.md) ([execution dossier](../todo/TODO-AIRLOCK-V010-MVP.md))

| Task | Title | Summary | Status | Depends On |
| --- | --- | --- | --- | --- |
| TASK-007 | Implement `0600` UDS listener, `LOCAL_PEERCRED` UID verification, and Gul `I1`/`I2`/`I3` endpoints | Serve `/aquarium/v1/describe` (`AQCB` digest), `/aquarium/v1/operations` (closed `class` & `action_class`), `sessions.list`, `panes.list`, `pane.status`, and bounded read-only `pane.watch` NDJSON streams. | Completed | TASK-005; TASK-006 |
| TASK-008 | Implement `stepup.key` HMAC takeover verification, single-writer lease, and expiry revocation | Enforce `pane_id` + `pane_generation` + `<= 300s` HMAC validation on `pane.takeover.acquire` / `pane.input` / `pane.resize`, single-writer preemption rules, `remote_terminal_enabled: false` default, and `byte_count`-only `0600` audit logging while preserving `herdr` panes on revocation. | Completed | TASK-007 |

## EPIC-004: Finalize Paired use-airlock Skill, UDS/Fake-hc Qualification, and v0.1.0 Release Readiness

**Status:** `Completed`

**Target Release:** `v0.1.0`

**Depends On:** EPIC-003

Reconcile `skills/use-airlock/` against shipped CLI/daemon envelopes, enroll system-installed `tide` (`v0.1.0`) `TMPDIR=/tmp tide check ./bin/airlock --cli --source-root .` and `hc` compatibility scenarios in `make test-deploy`, and prepare `v0.1.0` release artifacts ready for Aquarium `tool-catalog.json` (`terminal-bridge` soft slot) and post-`INIT-08` Gul `E35+` docking.

**Canonical Outcomes:** [`skills/use-airlock/SKILL.md`](../../skills/use-airlock/SKILL.md), [`docs/ops/release-policy.md`](../ops/release-policy.md), [`CHANGELOG.md`](../../CHANGELOG.md) ([execution dossier](../todo/TODO-AIRLOCK-V010-MVP.md))

| Task | Title | Summary | Status | Depends On |
| --- | --- | --- | --- | --- |
| TASK-009 | Finalize `skills/use-airlock`, embedded `tide-tree-sha256/v1` parity, and `make test-deploy` `tide check` gates | Sync `SKILL.md` (`< 10,000` B) and `references/*.md`, enroll `TMPDIR=/tmp tide check ./bin/airlock --cli --source-root .` and multi-client UDS takeover race/revocation stress checks in `make test-deploy`. | Completed | TASK-008 |
| TASK-010 | Reconcile `CHANGELOG.md`, bilingual READMEs, and `darwin/arm64` static `v0.1.0` release gates | Pass `make test` and `make test-deploy` on `AIRLOCK_TEST_INSTALLED_BINARY` static builds and prepare `v0.1.0` candidate handoff. | Completed | TASK-009 |
