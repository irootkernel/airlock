# Verification and Test Suite Guidance (`tests/`)

This directory guide covers Airlock's local-UDS Go integration suites (`tests/integration/`) and black-box Python CLI/daemon E2E suites (`tests/e2e/`). Pure in-memory Go unit tests live next to their packages under [`internal/`](../internal/AGENTS.md).

Repository-wide workflow, approval, commit-attribution, and release rules remain in root [`AGENTS.md`](../AGENTS.md).

## Area-to-Canonical-Document Map

| Path under `tests/` | Responsibility | Canonical Authorities |
| --- | --- | --- |
| `integration/` *(created in `EPIC-001`)* | Go Ginkgo v2 + Gomega (`-race`) suites verifying `< 103`-byte UDS binds, `0700`/`0600` modes, `LOCAL_PEERCRED` same-UID checks, `stepup.key` HMAC revocation, and 1x-compiled fake `hc` persistence | [TESTING.md](../TESTING.md#stage-mapping), [Testing and releasing](../docs/implementation-tips/testing-and-releasing.md) |
| `e2e/` | Native Python `pytest` black-box CLI/daemon suites exercising a 1x-built `airlock` binary (or `AIRLOCK_TEST_INSTALLED_BINARY`) across isolated `AIRLOCK_HOME` directories | [TESTING.md](../TESTING.md#e2e-environment), [CLI, daemon, and TIDE contract](../docs/specs/cli-daemon-and-tide-contract.md) |

## Local Working Rules

- **Short `< 103`-byte UDS paths & live-host isolation:** Always bind test sockets inside short `/tmp/al-*` directories (`AIRLOCK_HOME` override) and never touch the host's live `~/.root-kernel/airlock` daemon or live `herdr` panes.
- **Behavioral checks & negative sentinels (`AQTEST-013`, `AQTEST-014`):** Never assert wall-clock thresholds or prose substrings against `docs/` or `README*.md`; test observable UDS responses, permissions, HMAC refusals, and exit codes (`0`/`1`/`2`).
