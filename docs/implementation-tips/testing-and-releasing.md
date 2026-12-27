# Testing and Releasing Airlock

## Layer Discipline (`aquarium-test-contract/v2`)

1. **Pure In-Memory Unit Tests (`make test-unit`, `./internal/...`):**
   - Inject a narrow `Clock` seam into `internal/security` so 5-minute step-up HMAC TTL expiration, `5s` skew rejection, and `pane_generation` mismatch tests advance virtual time instantaneously without `time.Sleep` (`AQTEST-013`).
   - Assert the 4 official `tide-tree-sha256/v1` golden vectors, the 2 `Gul §9.1` `AQCB` contract digest vectors, and the 2 `Gul §7.3` `aq:git:{repo,worktree}` SHA-256 project-ref vectors directly in unit tests.
   - Test `OSC 7501` escape parsing, native `herdr-core` session/workspace pane bridging (no `workspace_roots` gate), and single-writer takeover locks over in-memory fake `herdr` ports (`AQTEST-004`).
2. **Local UDS & Fake-`hc` Integration Tests (`make test-int`, `./tests/integration/...`):**
   - Allocate short `< 103`-byte UDS directories via `os.MkdirTemp("/tmp", "al-*")` (because macOS `TMPDIR` `/var/folders/...` paths can exceed `103` bytes when nested) and verify `0700` home, `0600` `airlock.sock`, `0600` `stepup.key`, and macOS `LOCAL_PEERCRED` UID checks.
   - Compile a parameterized fake `hc` (`herdr-core`) helper binary **once per suite** (injected via `AIRLOCK_HC_BIN`) and verify that revoking an expired `pane.input` lease or restarting `airlock` leaves the fake `hc` process alive (`AQTEST-005`).
3. **Black-Box CLI & Daemon E2E Tests (`make test-e2e`, `tests/e2e/`):**
   - Build `./cmd/airlock` once per `pytest` session (or honor `AIRLOCK_TEST_INSTALLED_BINARY`), verify bare-SemVer `version --json`, zero-access `/tmp` `version --contract --json` compliance, zero-write `doctor` `service_state: "stopped"` vs `"running"`, `config <show|init|reset>`, `clean` `global`-scope rules, and clean `daemon run` / `daemon status` / `daemon stop` lifecycles in isolated `AIRLOCK_HOME` roots.

## Pre-Release Checklist

Follow the normative [Release policy](../ops/release-policy.md): reconcile [`CHANGELOG.md`](../../CHANGELOG.md), confirm [`README.md`](../../README.md) and [`README.ko.md`](../../README.ko.md) parity, pass `make test` and `make test-deploy`, pass system-installed `tide` (`v0.1.0`) `TMPDIR=/tmp tide check ./bin/airlock --cli --source-root .`, and package `darwin/arm64` static binaries with `.sha256` checksums.
