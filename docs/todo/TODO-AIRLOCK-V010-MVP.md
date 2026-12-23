# TODO-AIRLOCK-V010-MVP: Airlock `v0.1.0` Execution Dossier

- **Consumers:** [`EPIC-001`](../roadmap/README.md#epic-001-establish-tide-clitide-1-surface-root-kernelairlock-home-daemon-lifecycle-and-ginkgopytest-harness), [`EPIC-002`](../roadmap/README.md#epic-002-implement-herdr-core-hc--herdr-session-bridge-workspace-pane-scoping-osc-7501-and-i5-context_refs-relay), [`EPIC-003`](../roadmap/README.md#epic-003-implement-gul-i1i3-uds-endpoints-read-only-panewatch-and-daemon-side-stepupkey-hmac-takeover-security), [`EPIC-004`](../roadmap/README.md#epic-004-finalize-paired-use-airlock-skill-udsfake-hc-qualification-and-v010-release-readiness)
- **Lifecycle Authority:** Owned solely by [`docs/roadmap/README.md`](../roadmap/README.md).
- **Closeout Rule:** Retain until all four consumer Epics reach `Completed`, promote durable contracts to [`docs/specs/`](../specs/README.md), [`docs/architecture/`](../architecture/README.md), and [`docs/ops/`](../ops/README.md), replace `Detailed SOT` with `Canonical Outcomes`, and delete under Master's deletion grant.

## 1. Goal and Scope (`v0.1.0` Standalone Local UDS Bridge MVP)

Deliver `airlock v0.1.0` (`darwin/arm64` static Go `1.27.1+` CLI & UDS daemon + `skills/use-airlock`) without mutating `gul` or `aquarium`:

1. **`TIDE-CLI` & `TIDE-1` daemon uniformity (`0` MCP):** `version` (`--contract --json` with embedded `tide-tree-sha256/v1`), `doctor` (`status: "ready"` vs. `service_state: "running" | "stopped"`), `daemon <run|start|stop|restart|status>`, `context`, and `clean`.
2. **Mac-local UDS & `< 103`-byte home (`ADR-0001`):** `${AIRLOCK_HOME:-${ROOT_KERNEL_HOME:-~/.root-kernel}/airlock}` (`0700`), `run/airlock.sock` (`0600`, ~`51` B, `LOCAL_PEERCRED` same-UID verification, zero TCP ports).
3. **`herdr` / `hc` session bridge & `OSC 7501` + `I5` relay:** Non-invasive discovery of registered-workspace and agent-allocated panes (`hc` first in MVP, preserving `herdr` survival across `airlock` restarts), `pane_generation` tracking, `OSC 7501` states, and `I5` `context_refs` metadata.
4. **Daemon-side defense-in-depth (`ADR-0002`):** Read-only `pane.watch` default, `run/stepup.key` (`0600`) HMAC-SHA256 takeover verification (`pane_id` + `pane_generation` + `<= 300s` expiry), single-writer lock, zero keystroke replay, immediate expiry revocation leaving `herdr` running, and `remote_terminal_enabled: false` default.

## 2. Explicit Exclusions (`v0.1.0`)

- Any standalone web UI, TCP/HTTP/WebSocket listener, or MCP server.
- Custom `/dev/ptmx` PTY multiplexing independent of `herdr` / `hc`.
- Direct code edits inside `irootkernel/gul` (deferred cleanly to post-`INIT-08` `Gul E35+`).

## 3. Epic Checklists

### `EPIC-001` (`TASK-002`–`TASK-004`)
- [x] `airlock version` (`airlock v0.1.0`), `version --json` (bare SemVer `"0.1.0"`), 6-surface `version --contract --json` (`surfaces.service: uds`, `surfaces.mcp: {"supported":false}`, `surfaces.receipt: {"supported":false}`, `surfaces.clean.scopes: ["global"]`, `surfaces.config.supported: true`), and zero-write `doctor --contract --json` (`service_state: "stopped"` exits `0`).
- [x] `< 103`-byte UDS path length check and `0700` `<AIRLOCK_HOME>` initialization; `airlock config <show|init|reset>`; `daemon run|start|stop|restart|status` (stripping `AQUARIUM_CONTEXT` per `Gul D13`); and `clean (--older-than <Nd> | --all) [--dry-run] [--json]` (rejecting `-C`/`--target` and preserving `config.yaml`).
- [x] Ginkgo v2 + Gomega (`-race`) unit/int (including the 4 `tide-tree-sha256/v1` golden vectors) and Python `pytest` E2E harness green via `make test`.

### `EPIC-002` (`TASK-005`–`TASK-006`)
- [x] Non-starting `herdr-core` (`hc`) JSON adapter (`AIRLOCK_HC_BIN` seam) lists registered-workspace (`workspace_roots`) and agent-allocated panes (`aq:*` / `subagent_pane`) while excluding arbitrary personal shells.
- [x] `OSC 7501` (`\x1b]7501;state=...`) and `I5` `context_refs` (verified against the 2 official `Gul §7.3` `aq:git:{repo,worktree}` SHA-256 vectors) relayed as observation-only metadata with deterministic `pane_generation`.

### `EPIC-003` (`TASK-007`–`TASK-008`)
- [x] `0600` UDS server enforces `LOCAL_PEERCRED` same-UID check, accepts `Host: localhost`, validates `I2` `Aquarium-*` headers, and serves Gul `Rev 1.7.0` `/aquarium/v1/describe` (`AQCB` digest vectors), `/aquarium/v1/operations` (closed `class` & 11-value `action_class`), `sessions.list`, `panes.list`, `pane.status`, and bounded NDJSON `pane.watch`.
- [x] `pane.takeover.acquire` / `pane.input` / `pane.resize` verify `32`-byte `0600` `stepup.key` `v1.<payload>.<sig>` HMAC-SHA256 tokens (`pane_id` + `pane_generation` + `<= 300s` expiry), enforce single-writer exclusivity, revoke immediately on expiry without killing `hc`, and write redacted `byte_count`-only `0600` `takeover-audit.jsonl` entries.

### `EPIC-004` (`TASK-009`–`TASK-010`)
- [x] `skills/use-airlock` (`< 10,000` B `SKILL.md`) passes standalone link containment and `tide-tree-sha256/v1` parity; `TMPDIR=/tmp tide check ./bin/airlock --cli --source-root .`, `make test`, and `make test-deploy` pass on sealed `darwin/arm64` binary.
