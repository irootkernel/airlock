# Airlock Documentation

This index establishes the canonical `single-scope` documentation model for the Airlock repository (`airlock` CLI/UDS daemon and paired `$use-airlock` skill).

## Audience and Version Scope

This tree is written for Airlock maintainers and ecosystem integrators. The root [`README.md`](../README.md) is the user-facing product overview, and [`README.ko.md`](../README.ko.md) is its maintained Korean translation.

The Go binary version constant (`internal/cli`) and paired skill digest own the shipped artifact identity, the root [`CHANGELOG.md`](../CHANGELOG.md) owns cumulative release history and the one open candidate when present, and [`docs/roadmap/README.md`](roadmap/README.md) owns active and planned delivery work. Maintainer documents strictly separate **AS-IS** current contracts and implemented behavior from **TO-BE** planned work by role directory without duplicating release or roadmap lifecycle state.

## Profile and Scope

- Profile: `single-scope`
- Delivery scope: `Airlock`
- Canonical roadmap: [`docs/roadmap/README.md`](roadmap/README.md)
- Roadmap namespace: `docs/roadmap/README.md`

## Role Ownership

| Role | Canonical owner | Boundary | Purpose |
| --- | --- | --- | --- |
| Specifications | [`docs/specs/README.md`](specs/README.md) | **AS-IS** | Aquarium TO-BE (`First Impact` `v0.2.0`) & `TIDE v1.0` contracts, Gul `Rev 1.7.0` `I1`/`I2`/`I3`/`I5` UDS operations, `hc`/`OSC 7501` relay, and `stepup.key` takeover security |
| Architecture | [`docs/architecture/README.md`](architecture/README.md) | **AS-IS** | Lifecycle separation between `Gul` and `herdr`, UDS transport boundary (`D53`), package layout, and defense-in-depth model |
| Architecture decision records | [`docs/architecture-decision-records/README.md`](architecture-decision-records/README.md) | **AS-IS** | Accepted, superseded, deprecated, and rejected architectural decisions with durable rationale |
| Implementation tips | [`docs/implementation-tips/README.md`](implementation-tips/README.md) | **AS-IS** | Non-normative maintainer guidance for `< 103`-byte UDS testing, fake `hc` harnesses, `race` safety, and releases |
| Operations | [`docs/ops/README.md`](ops/README.md) | **AS-IS** | Local `~/.root-kernel/airlock` UDS daemon diagnosis/recovery runbooks and normative repository release policy |
| Roadmap | [`docs/roadmap/README.md`](roadmap/README.md) | **TO-BE / Delivery State** | Adopted `EPIC-NNN` and `TASK-NNN` identity, ordering, dependencies, lifecycle vocabulary, and current status |
| TODO and work dossiers | [`docs/todo/README.md`](todo/README.md) | **TO-BE** | Future epic-sized candidates plus temporary execution SOT dossiers for adopted epics (promoted and deleted at closeout) |
| Deferred feedback | [`docs/deferred-feedback/README.md`](deferred-feedback/README.md) | **TO-BE** | Small actionable findings intentionally postponed from current work |

## Maintainer Navigation

- Start with [Specifications](specs/README.md) for the [Aquarium TO-BE (`First Impact`) & `TIDE v1.0` wire reference](specs/tide-and-aquarium-tobe.md), [`TIDE-CLI` and daemon contracts](specs/cli-daemon-and-tide-contract.md), [Gul `I1`/`I3` UDS operations, `hc` adapter & `OSC 7501` relay](specs/uds-operations-and-osc7501.md), and [Step-up HMAC & exclusive takeover security](specs/stepup-and-takeover-security.md).
- Read [Architecture](architecture/README.md) for the core boundaries connecting `Gul`, `airlock`, and `herdr` / `herdr-core` (`hc`).
- Review [Architecture decision records](architecture-decision-records/README.md) (`ADR-0001`–`ADR-0003`) for why `airlock` runs as an external local UDS daemon rather than embedding PTY state inside `Gul`, exposing an MCP server, or retaining `herdr-tui`.
- Follow [Implementation tips](implementation-tips/README.md) and [Testing and releasing](implementation-tips/testing-and-releasing.md) when modifying UDS handlers, `hc` adapters, or release artifacts.
- Use [Operations](ops/README.md) for the [Local UDS daemon and socket recovery runbook](ops/daemon-and-socket-runbook.md) and the normative [Release policy](ops/release-policy.md).
- Check the [Roadmap](roadmap/README.md) for delivery state, [TODO and work dossiers](todo/README.md) for post-`M-11` / `INIT-08` `Gul` docking candidates (no execution dossier currently active), and [Deferred feedback](deferred-feedback/README.md) for postponed minor items.

## Directory Agent Guidance Coverage

This repository explicitly adopts whole-repository directory `AGENTS.md` coverage, keeping the distributed skill tree (`skills/use-airlock/`) free of maintainer-only guides so standalone `~/.agents/skills/use-airlock` installations preserve deterministic `tide-tree-sha256/v1` digests:

| Implementation Area | Guide Path | Coverage Status | Notes |
| --- | --- | --- | --- |
| CLI and daemon binary entrypoint (`cmd/*`) | [`cmd/AGENTS.md`](../cmd/AGENTS.md) | Complete | Thin process composition root (`cmd/airlock`) delegating to `internal/cli` |
| Core CLI, config, daemon, UDS server, security, `herdr` adapter, and `TIDE` packages (`internal/*`) | [`internal/AGENTS.md`](../internal/AGENTS.md) | Complete | Covers `cli`, `config`, `daemon`, `uds`, `security`, `herdr`, and `tide` boundaries |
| Distributed paired Agent Skill (`skills/use-airlock/*`) | [`skills/AGENTS.md`](../skills/AGENTS.md) | Complete | Placed at `skills/` (outside `skills/use-airlock/`) so maintainer guidance never enters the packaged skill digest |
| UDS integration, black-box CLI/daemon E2E, and fake-`hc` suites (`tests/*`) | [`tests/AGENTS.md`](../tests/AGENTS.md) | Complete | Covers `< 103`-byte UDS Go integration suites and Python `pytest` E2E suites |

- **Declared coverage:** Whole repository (`cmd/`, `internal/`, `skills/`, `tests/`).
- **Remaining gaps:** None. Root [`AGENTS.md`](../AGENTS.md) is the sole repository-wide governance instruction file; zero root or nested `CLAUDE.md` files exist.

## Source-of-Truth Precedence

- [`docs/roadmap/README.md`](roadmap/README.md) alone owns delivery identity (`EPIC-*`, `TASK-*`) and lifecycle status; [`docs/todo/README.md`](todo/README.md) and [`docs/deferred-feedback/README.md`](deferred-feedback/README.md) never act as competing status authorities.
- Temporary `docs/todo/TODO-*.md` execution dossiers govern detailed implementation checklists for complex active/planned epics until closeout, when accepted durable contracts are promoted to AS-IS owners and settled dossiers are deleted.
- [`docs/specs/README.md`](specs/README.md) catalogs normative specifications and points to their owning Go packages (`cmd/`, `internal/`) and paired skill files (`skills/use-airlock/`).
- [`docs/architecture/README.md`](architecture/README.md) and [ADRs](architecture-decision-records/README.md) own structural boundaries and accepted design rationale.
- [`docs/ops/README.md`](ops/README.md) owns operator runbooks, and [`docs/ops/release-policy.md`](ops/release-policy.md) (designated by root [`AGENTS.md`](../AGENTS.md)) owns normative release prerequisites and publication order.
- [`Makefile`](../Makefile), [`TESTING.md`](../TESTING.md), and [`.gaori/tester.yaml`](../.gaori/tester.yaml) own executable verification behavior under `aquarium-test-contract/v2`.
- [`CHANGELOG.md`](../CHANGELOG.md) owns cumulative release notes; [`README.md`](../README.md), [`README.ko.md`](../README.ko.md), and [`LICENSE`](../LICENSE) own public product and licensing contracts.

## Roadmap Identity

- Epic IDs match `EPIC-[0-9]{3,}` and task IDs match `TASK-[0-9]{3,}`.
- Epic and task sequences are independent and monotonic across [`docs/roadmap/README.md`](roadmap/README.md) and any future archive (`docs/roadmap/archive/README.md`).
- Task numbering never restarts per epic, and no ID is reused after deletion, deferral, completion, archival, or cancellation.
- IDs do not encode execution order; task tables and explicit `Depends On` columns define ordering.
- `docs/roadmap/README.md` is the roadmap namespace.

## Language

English is canonical for repository code, comments, documentation, CLI output, schemas, and artifacts. [`README.ko.md`](../README.ko.md) is the maintained Korean translation of the public product overview and stays synchronized with [`README.md`](../README.md).

## Documentation Checks

Run these self-contained, non-writing checks from the canonical Git root (no external sibling repository path required):

```bash
python3 -I -B scripts/check_markdown_links.py --repository "$(pwd -P)"
if command -v seachart >/dev/null 2>&1; then seachart check --repository "$(pwd -P)"; fi
if command -v tide >/dev/null 2>&1 && [ -x ./bin/airlock ]; then TMPDIR=/tmp tide check ./bin/airlock --cli --source-root "$(pwd -P)"; fi
git --no-pager diff --check
```
