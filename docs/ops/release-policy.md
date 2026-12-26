# Release Policy

This document is the normative release policy for `irootkernel/airlock`, designated by root [`AGENTS.md`](../../AGENTS.md). It defines prerequisites and verification gates; it never grants authority to tag, push, install on host, or publish a release without Master's explicit approval.

## Target Environment and Scope

- **Target artifact:** `airlock` static CLI & UDS daemon executable (`darwin/arm64`) + `.sha256` digest and paired `skills/use-airlock` tree (`tide-tree-sha256/v1`).
- **Owner:** Repository maintainers operating through `$aquarium:release-handler` under Master's release and publication approval boundaries.
- **Versioning:** Semantic Versioning (`vMAJOR.MINOR.PATCH`). Breaking CLI, `TIDE-1`, or `I1`/`I3` wire changes during `0.y.z` increment `MINOR`.

## Pre-Release Gates and Safe Read-Only Diagnosis

1. **Clean Git worktree & zero secret leakage:** Verify empty `git status --porcelain --untracked-files=all`, canonical `main` branch state, and zero tracked `.sock` or key artifacts.
2. **Release notes & bilingual README alignment:** Reconcile [`CHANGELOG.md`](../../CHANGELOG.md) and confirm [`README.md`](../../README.md) and [`README.ko.md`](../../README.ko.md) match shipped behavior.
3. **Full automated verification (`aquarium-test-contract/v2`):**
   - Pass `make test` (`test-prepare` -> `test-unit` -> `test-int` -> `test-e2e`) via `$use-gaori` (`full`).
   - Pass `make test-deploy` via `$use-gaori` (`deploy`).
4. **`TIDE v1.0` & Security Invariant Verification:**
   - Verify `airlock version` outputs 1-line `airlock v<version>`, `airlock version --json` outputs bare SemVer `{"name":"airlock","version":"<version>"}`, and neutral-`/tmp` `airlock version --contract --json` exits `0` under zero-access conditions with all 6 required `surfaces` and exact `skills/use-airlock` `tide-tree-sha256/v1` parity.
   - Verify `airlock doctor --contract --json` reports `status: "ready", service_state: "stopped"` (`exit 0`, zero writes) in an isolated temp home when the daemon is stopped.
   - Run the system-installed `tide` (`v0.1.0`) validator: `TMPDIR=/tmp tide check ./bin/airlock --cli --source-root .`.
5. **Host-Pinned Guard (`ADR-0008`):** Building or tagging a release candidate must never overwrite `~/.local/bin/airlock`, `~/.agents/skills/use-airlock`, or restart a live host daemon without separate host-install approval.

## Bounded Release Procedure

1. Settle [`CHANGELOG.md`](../../CHANGELOG.md) and version constant in one reviewed release diff.
2. Build `CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath` in an out-of-worktree directory and record `SHA256SUMS`.
3. Re-run `AIRLOCK_TEST_INSTALLED_BINARY=<built-binary> make test-e2e` and `make test-deploy`.
4. Commit `[REL] Release v<version>` via `$aquarium:task-commit` / `$aquarium:agent-commit` and, after separate publication approval, push annotated tag `v<version>` and publish release assets.
5. Record binary SHA-256 and `tide-tree-sha256/v1` for Aquarium's `tool-catalog.json` (`terminal-bridge` soft slot) and post-`INIT-08` Gul `E36+` (`M-12A`) `tool_registry.go` docking against `herdr-core-sessions/v1` (`13` UDS ops / `16` errors, closed 4-field `airlock.envelope/v1`).

## Rollback and Escalation

Discard out-of-worktree build artifacts on any pre-publication gate failure and fix forward on `main`. Never rewrite or delete a published Git tag without Master's explicit destructive-Git authorization. Escalation owner: Master (`irootkernel`).
