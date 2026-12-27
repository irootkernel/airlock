# Testing

## Contract

- Contract: `aquarium-test-contract/v2`
- Profile: `make`

The root `Makefile` is the sole top-level test orchestration authority across Go and Python layers. It declares `.NOTPARALLEL:` so top-level stages run serially (`prepare -> unit -> int -> e2e`) without overlap under `make -j`, while leaf runners parallelize safely across isolated temporary state directories.

Automated tests verify CLI/`TIDE-1` wire contracts, UDS socket permissions (`0700`/`0600`) and same-UID peer checks, `stepup.key` HMAC token validation (`pane_id` + `pane_generation` + expiry), single-writer takeover locks, `OSC 7501` state parsing, and `herdr` / `hc` adapter boundaries. Tests never assert quantitative wall-clock thresholds (`AQTEST-013`), never match prose in `docs/` or `README*.md` (`AQTEST-014`), and never touch the host's live `~/.root-kernel/airlock` socket or live `herdr` sessions.

## Canonical Commands

- Everyday complete serial gate: `make test`
- Read-only static & structural preparation: `make test-prepare`
- Pure in-memory Go unit tests: `make test-unit`
- Local UDS & fake-`hc` Go integration tests: `make test-int`
- Black-box CLI & daemon lifecycle Python E2E tests: `make test-e2e`
- Heavy / cross-binary deploy-tier gate (disjoint from `make test`): `make test-deploy`
- Local binary build helper (outside test stages): `make build`

`Makefile` exports non-interactive and zero-auto-install environment guards (`MISE_AUTO_INSTALL=0`, `MISE_EXEC_AUTO_INSTALL=0`, `GOTOOLCHAIN=local`, `GOFLAGS=-mod=readonly`, `GIT_TERMINAL_PROMPT=0`, `GIT_PAGER=cat`, `PAGER=cat`, `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`, `AIRLOCK_IGNORE_LOCAL_CONFIG=1`, and empty `PYTEST_ADDOPTS`).

## Stage Mapping

| Stage | Boundary & Ownership |
| --- | --- |
| `test-prepare` | Read-only `gofmt -l cmd internal tests` formatting check, `go vet ./...`, full-repository Markdown relative-link and `#heading-anchor` reachability (`scripts/check_markdown_links.py`), Python harness lint/format check, conditional `seachart check`, and `git --no-pager diff --check`. |
| `test-unit` | Pure in-memory Go unit suites (`./internal/...`) covering `TIDE-CLI` option parsing, `tide-tree-sha256/v1` golden vectors, `OSC 7501` state machine transitions (`idle`, `working`, `blocked`, `done`, `error`, `unknown`), `I5` `context_refs` sanitization and `Gul §7.3` vectors, direct native `herdr-core` session/workspace pane bridging without `workspace_roots`, `Gul §9.1` `AQCB` digest vectors, HMAC `stepup` token verification/expiry/generation-mismatch rejection, and single-writer takeover lock arbitration over in-memory fakes with zero sockets or subprocesses (`AQTEST-004`). |
| `test-int` | Local-boundary Go integration suites (`./tests/integration/...`) exercising real Unix domain sockets under short `< 103`-byte temporary `AIRLOCK_HOME` and `XDG_STATE_HOME` paths (`0700` dir, `0600` `airlock.sock` and `stepup.key`), macOS `LOCAL_PEERCRED` UID verification, multi-session `fakehc` `AF_UNIX` JSON-RPC 2.0 servers (`sessions.list` running/stopped, `session.create`, default-protected `session.delete` `park`/`purge`, env scrub checks, `tether` strict 4-field `airlock.envelope/v1` interop, `pane.watch`, 16-client `pane.takeover.acquire` contention, and expiry revocation leaving `fakehc` alive) (`AQTEST-005`). |
| `test-e2e` | Black-box Python `pytest` suites (`tests/e2e/`) compiling `./cmd/airlock` once per session (or honoring `AIRLOCK_TEST_INSTALLED_BINARY`) and testing `airlock version` (bare-SemVer `--json` and 6-surface `--contract --json` with `herdr-core-sessions/v1` in neutral `/tmp`), `airlock doctor` (`service_state: "stopped"` vs `"running"` with isolated `XDG_STATE_HOME`), `airlock config <show|init|reset>`, `airlock clean` (`global` scope), `airlock daemon start|status|restart|stop` against isolated `AIRLOCK_HOME` roots, and paired `skills/use-airlock` `tide-tree-sha256/v1` parity (`AQTEST-006`). |
| `test-deploy` | Disjoint heavy/compatibility deploy-tier gate executing system-installed `tide` (`v0.1.0`) `TMPDIR=/tmp tide check <binary> --cli --source-root .` (when present on `PATH`) plus `scripts/verify_deploy_gate.py` `TIDE v1.0` binary conformance (`herdr-core-sessions/v1`, `13` ops / `16` errors) and 12-worker multi-client UDS takeover race/revocation stress qualification against an isolated `fakehc` `AF_UNIX` session (`AQTEST-007`). |

All transient UDS test roots use short paths (`< 103`-byte macOS `sun_path` limit), clean up on pass, and preserve out-of-worktree diagnostic directories only on failure (`AQTEST-011`).

## Test Frameworks

| Language and layer | Framework | Dependency evidence | Command | Waiver |
| --- | --- | --- | --- | --- |
| Go unit (`internal/...`) | Ginkgo v2 + Gomega (`-race`) | `go.mod` (`go 1.27.5`, `ginkgo/v2 v2.40.2`, `gomega v1.47.4`) | `make test-unit` | None |
| Go integration (`tests/integration/...`) | Ginkgo v2 + Gomega (`-race`) | `go.mod` (`go 1.27.5`, `ginkgo/v2 v2.40.2`, `gomega v1.47.4`) | `make test-int` | None |
| Python black-box CLI & daemon E2E (`tests/e2e/`) | Native `pytest` functions & plain `assert` | `pyproject.toml`, `requirements.txt` | `make test-e2e` | None |

## Gaori Mapping

Outer-layer Gaori wraps root `Makefile` targets via `.gaori/tester.yaml` (`version: 2`); `Makefile` recipes never invoke `gaori` directly. Aggregate timeouts satisfy `timeout_sec(base) >= prepare + unit + int + e2e` (`1500 >= 300 + 300 + 300 + 600`).

| Gaori command ID | Handler | Output family | Parser | Timeout (s) |
| --- | --- | --- | --- | --- |
| `base` | `make test` | Mixed Make, Go, and Python stages | `generic` | `1500` |
| `prepare` | `make test-prepare` | Static format, vet, and link checks | `generic` | `300` |
| `unit` | `make test-unit` | Ginkgo v2 (`internal/...`) | `ginkgo` | `300` |
| `int` | `make test-int` | Ginkgo v2 (`tests/integration/...`) | `ginkgo` | `300` |
| `e2e` | `make test-e2e` | Python `pytest` (`tests/e2e`) | `pytest` | `600` |
| `deploy` | `make test-deploy` | `tide check` & multi-client UDS deploy qualification | `generic` | `900` |

## E2E Environment

`tests/e2e/` builds `./cmd/airlock` once per `pytest` session (or uses `AIRLOCK_TEST_INSTALLED_BINARY`), allocates short `< 103`-byte temporary `AIRLOCK_HOME` directories under `/tmp`, and spawns isolated foreground/background daemon instances bound only to synthetic fake `hc` fixtures. No user-global `~/.root-kernel/airlock`, LaunchAgents, TCP ports, or live `herdr` multiplexers are touched.

## Language Diagnostics

- `gofmt -l cmd internal tests` enforces canonical Go formatting in `test-prepare` without mutating tracked files.
- `go vet ./...` and `.golangci.yml` linters check static Go correctness.
- `-race` enables the Go race detector across concurrent UDS stream, lock, and token-expiry suites on `darwin/arm64`.
- `ruff format --check` and `ruff check` validate Python helper and E2E scripts under `scripts/` and `tests/`.

## Legacy Waivers

None. As a greenfield `Phase 1-B` repository, `airlock` carries zero `AQTEST-*` legacy waivers.
