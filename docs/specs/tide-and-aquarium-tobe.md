# Aquarium TO-BE (`First Impact`) & TIDE v1.0 Self-Contained Wire Reference

This document makes `airlock` 100% self-contained for isolated development inside this directory alone. It documents:
1. **Aquarium AS-IS (`v0.1.24`/`v0.1.25` host-pinned) vs. TO-BE (`First Impact` / `Aquarium v0.2.0`)** ecosystem architecture, the `terminal-bridge` soft capability slot, independent `airlock` vs. `tether` daemon separation, and post-`INIT-08` **Gul Cockpit** docking;
2. **The system-installed `tide` (`v0.1.0`) conformance validator CLI** (`tide check <binary> ...`); and
3. **The complete `TIDE v1.0` wire specification** (`TIDE-CLI`, `TIDE-1A`, `TIDE-1B`, `tide.error/v1`, `tide-tree-sha256/v1` byte framing + 4 official golden vectors, `airlock clean` `global` scope, `airlock config <show|init|reset>`, and strict flat `/config.yaml` parsing).

## 1. Aquarium AS-IS vs. TO-BE (`First Impact` / `Aquarium v0.2.0`) Context

### 1.1 Host-Pinned Development Boundary (`ADR-0008`)

- **Current host runtime (AS-IS):** While `airlock` is being developed, the developer Mac runs the pinned production Aquarium plugin (`v0.1.24` / `v0.1.25`) alongside live `herdr` / `herdr-core` (`hc`) sessions and `Gul` Cockpit.
- **Strict non-interference:** Building or testing `airlock` inside this repository must **never** write to or replace `~/.local/bin/*`, `~/.agents/skills/*`, `~/.aquarium/`, or the live host `~/.root-kernel/airlock` daemon, and must **never** start, stop, or send input to the developer's live `herdr` / `hc` terminals. Unit, integration, and E2E suites must always override `AIRLOCK_HOME` to a short `< 103`-byte temporary directory (e.g., `/tmp/al-*`) and talk exclusively to in-memory fakes or suite-local fake `herdr` / `hc` helper binaries.

### 1.2 Aquarium TO-BE (`First Impact` / `Aquarium v0.2.0`) & Post-`INIT-08` Gul Docking

`airlock` is built natively for **Aquarium `v0.2.0` (`First Impact`)** and **Gul Cockpit (`Aquarium Interface Set v1`, `Rev 1.7.0`)**:

1. **Unified 21-Skill Harness & Soft Capability Slot (`tool-catalog.json`):**
   - Aquarium `v0.2.0` consolidates `34` flat skills and ~63,000 lines of Python inspectors into one `21`-skill plugin (`$aquarium:setup-upgrade`, `$aquarium:setup-tools`, `$aquarium:setup-docs`, `$aquarium:setup-tests`, `$aquarium:status`, `$aquarium:agent-work`, `$aquarium:agent-commit`, plus Podway-backed `epic-squad` / `epic-handler` / `initiative-commander`) powered by `tool-catalog.json` and `tide_client.py`.
   - `tool-catalog.json` reserves the optional `terminal-bridge` soft slot:
     ```json
     {
       "name": "airlock",
       "required": false,
       "capability_slot": "terminal-bridge",
       "min_version": "0.1.0",
       "capabilities_provided": [
         "terminal-bridge/v1",
         "herdr-core-sessions/v1",
         "osc-7501-relay/v1",
         "context-refs/v1"
       ],
       "fallback_when_absent": "none"
     }
     ```
   - **Absence / Stopped Never Blocks:** When `airlock` is not installed or its daemon is stopped (`service_state: "stopped"`), `airlock doctor` exits `0` (`status: "ready"`), `$aquarium:status` reports the optional service cleanly without warnings or errors, and local `herdr` TUI workflows (`epic-squad`, `herdr-review`, `initiative-commander`) proceed with zero friction.
2. **External Local UDS Architecture (`D53`), Independent Daemon Separation (`airlock` vs. `tether`), & Post-`INIT-08` Gul `E36+` Docking:**
   - Per Gul's `D53` single-gateway rule, `Gul` is the **sole** browser/Tailnet web UI and external network listener for human Cockpit control on the Mac. `airlock` opens **zero TCP/HTTP/WebSocket ports** and ships **zero web UI**; it listens strictly on `<AIRLOCK_HOME>/run/airlock.sock` (`mode 0600`, `LOCAL_PEERCRED` same-UID peer check) speaking Gul `I1` (`/aquarium/v1/describe`), `I2` (`Aquarium-*` headers), `I3` (`/aquarium/v1/operations`), and `I5` (`aq:*` `context_refs`).
   - **Independent daemon boundary (`airlock` vs. `tether`):** `airlock` (human Cockpit terminal bridge, `Aquarium-Actor: user` exclusively; `stepup.key` HMAC required on `session.create`, `session.delete`, `pane.create`, `pane.takeover.acquire`, `pane.input`, and `pane.resize`; `pane.takeover.release` matches `lease_id` or `Aquarium-Principal-Ref`; local-only `service.reload` uses `LOCAL_PEERCRED` + `Aquarium-Actor: user` without HMAC) and `tether` (external Cloud LLM OAuth/Tailscale Funnel Remote MCP gateway with its own `herdr-owned.json` agent pane ledger) run as completely independent daemons talking directly to host `herdr-core` (`hc`). `airlock` never opens an `actor: "agent"` mutation path or depends on `tether`, and `tether` never requires `airlock` to be running; when `airlock.sock` is active, `tether` may perform an optional read-only `GET /api/v1/panes/{pane_id}` advisory lock check (zero `Aquarium-*` headers, URL-encoded `%3A` IDs supported) reading strict closed 4-field `airlock.envelope/v1` `data.pane.takeover.locked`.
   - `airlock` develops and qualifies independently against the Gul `Rev 1.7.0` UDS contract (`0` edits to the `gul` repository during `INIT-08`). Once Gul completes `INIT-08`, Gul `E36+` registers `airlock` (`M-12A`), enabling Cockpit operators to browse `herdr-core` (`default`, named sessions `running` / `stopped`) sessions/workspaces/panes, create/park/purge non-`default` sessions, highlight `OSC 7501` `blocked` worker/reviewer panes, watch read-only terminal output (`pane.watch`), perform short-lived `stepup.key`-verified interactive takeover (`pane.takeover.acquire` + `pane.input`), and open new detached background panes (`pane.create`).
3. **CLI-First `0`-MCP Discipline & Unified `~/.root-kernel/airlock` Home (`ADR-0018`):**
   - `airlock` exposes **zero MCP tools** (`surfaces.mcp: {"supported": false}`); agents inspect readiness or `I5` pane context via `$use-airlock` CLI subcommands (`airlock doctor`, `airlock daemon status`, `airlock context`).
   - All runtime state lives under `${AIRLOCK_HOME:-${ROOT_KERNEL_HOME:-~/.root-kernel}/airlock}` (`0700`), keeping `<AIRLOCK_HOME>/run/airlock.sock` around `51` bytes on `/Users/<user>/.root-kernel/airlock/run/airlock.sock` (safely below macOS's `103`-byte `sun_path` limit).

## 2. System-Installed `tide` (`v0.1.0`) CLI Validator Guide

The `tide` (`v0.1.0`) conformance validator CLI is **installed on the host system (`PATH`)**. Run the installed `tide` executable directly against built `airlock` binaries during development and inside `make test-deploy`.

### 2.1 `tide` CLI Commands and Options

*(Note: The executable name is `tide` with subcommand `check` — i.e., `tide check <binary>`, NOT `tide-check`.)*

```bash
tide version [--json]
tide --version
tide help [check | version | help]

tide check <binary> [--cli] [--mcp] [--json] [--repo <path>] [--source-root <path>] \
  [--skill-root [<name>=]<path>]... [--allow-digest-prefix <prefix>] [--allow-legacy-version] \
  [--expect-worktree-clean] [--expect-mcp-receipt-tool <name>] [--expect-mcp-receipt-args <json>] \
  [--expect-receipt-cmd <arg>...]
```

- **Exit codes:** `0` when all applicable checks `pass` (or are `unverified`/`skip`); `1` when any check reports `fail`; `2` on `tide` usage/environment errors (`tide: <message>` on `stderr`).
- **JSON report (`--json`):** `{"tool":"tide","target":"<abs-binary>","result":"pass|fail","checks":[{"id":"...","status":"...","summary":"..."}]}`.

### 2.2 Mandatory `tide check` Invocation Rules for `airlock`

1. **Canonical `airlock` conformance command:**
   ```bash
   TMPDIR=/tmp tide check ./bin/airlock --cli --source-root .
   ```
   *(Because `airlock` declares `surfaces.receipt: {"supported": false}` and `surfaces.mcp: {"supported": false}`, do **not** pass `--mcp` or `--expect-receipt-cmd`; `tide check` automatically marks `TIDE-2` and `MCP` checks `skip` and validates all `TIDE-CLI`, `TIDE-1A`, `TIDE-1B` service-daemon, `clean` `global`-scope, `config` `<show|init|reset>`, and `paired_skills` `tide-tree-sha256/v1` checks!)*
2. **`TMPDIR` MUST resolve outside any Git repository and outside `--source-root` / `--skill-root`:**
   `tide check` runs `git rev-parse --git-dir` on `TMPDIR` and exits `2` (`"set TMPDIR elsewhere"`) if `TMPDIR` sits inside a Git repository or skill tree. Always run with `TMPDIR=/tmp`.

### 2.3 Exact `tide check --cli` Probes That `airlock` MUST Pass

1. **Zero-access `version --contract --json` (`cli.contract.*`, `tide1.contract.*`, `tide1.skill.*`):**
   - Runs from neutral `/tmp` with `chmod 0000` `HOME` / `ROOT_KERNEL_HOME` / `AIRLOCK_HOME` and monitored proxy ports (`zero-access`): must exit `0` with zero filesystem touches and zero network connections.
   - `version --contract` without `--json` must exit `2` with empty `stdout` and `airlock: ...` on `stderr`.
   - `paired_skills[0]` (`use-airlock` -> `skills/use-airlock`) must match `tide-tree-sha256/v1` byte-for-byte.
2. **Version, Help, and `tide.error/v1` (`cli.version.*`, `cli.help`, `cli.error.invalid-usage`):**
   - `airlock version` / `airlock --version` -> `airlock v<semver>\n` (exit `0`).
   - `airlock version --json` -> `{"name":"airlock","version":"<semver>"}\n` (**bare SemVer without leading `v`**; `tide check` rejects `"v0.1.0"` unless `--allow-legacy-version` is passed!).
   - `-h`, `--help`, `help`, `help version` -> exit `0` with non-empty `stdout` and empty `stderr`.
   - Unknown flag in JSON/contract mode (`airlock version --contract --json --definitely-unknown-flag`) -> exit `2` with 1 valid `tide.error/v1` JSON object (`error.code == "INVALID_USAGE"`) on `stdout` and empty `stderr`.
3. **Doctor & Stopped-Daemon Invariant (`cli.doctor.*`, `tide1.doctor.*`):**
   - `airlock doctor` (human), `airlock doctor --json`, and `airlock doctor --contract --json` run inside an empty isolated `HOME` / `AIRLOCK_HOME` with **zero writes or mtime mutations**.
   - Because `surfaces.doctor` is `{"supported": true, "target_kind": "none", "target_flag": null}`, `target` is always `{"kind": "none", "root": null}` and passing `-C` / `--target` to `airlock doctor` fails with `INVALID_USAGE` (exit `2`).
   - When the daemon is not running in that empty home, `service_state` MUST be `"stopped"`, no `checks[]` entry may report `"warn"` or `"fail"` solely because the daemon is stopped (or because optional `herdr`/`hc` is not running), `status` is `"ready"`, and exit code is `0` (`tide1.doctor.stopped-service`).
4. **Config Surface (`cli.config.*` — Required When `surfaces.config.supported == true`):**
   - `airlock config show` (exit `0`, read-only — creates zero files in empty `AIRLOCK_HOME`, names the resolved `<AIRLOCK_HOME>/config.yaml` path on `stdout`, and prints effective default config YAML or `--json` object).
   - `airlock config init` (exit `0`, creates `<AIRLOCK_HOME>` `0700` and `<AIRLOCK_HOME>/config.yaml` `0600`; refuses to overwrite an existing `config.yaml` unless `reset --yes` is called, exiting `2`).
   - `airlock config reset --dry-run` (exit `0`, zero filesystem mutations); `airlock config reset` without `--yes` (exit `2` refusal, zero mutations); `airlock config reset --yes` (exit `0`, atomically rewrites `<AIRLOCK_HOME>/config.yaml` `0600` back to defaults via temp file + `fsync` + `rename` inside `<AIRLOCK_HOME>`).
   - `airlock config --definitely-unknown-subcommand` -> exit `2` with `airlock: <message>\n` on `stderr` and empty `stdout`.
5. **Clean Surface (`cli.clean.*` — Global-Only Scope):**
   - Because `surfaces.clean` is `{"supported": true, "scopes": ["global"]}`, passing `-C <dir>` or `--target <dir>` to `airlock clean` MUST be rejected with exit `2` (`cli.clean.scope-flags`, `INVALID_USAGE`)!
   - Missing selector, both `--all` and `--older-than`, `--older-than 0d`, or overflowing duration (`999999999999999999999d`) -> exit `2` with `airlock: <message>\n` on `stderr` (or `tide.error/v1` on `stdout` when `--json` is passed).
   - `airlock clean --all --dry-run` and `airlock clean --all --dry-run --json` -> exit `0` with zero filesystem deletions or writes.
   - `airlock clean (--older-than <Nd> | --all) [--json]` -> prunes stale `<AIRLOCK_HOME>/logs/takeover-audit*.jsonl` archives and dead `<AIRLOCK_HOME>/run/airlock.sock` socket remnants (when no live daemon holds `<AIRLOCK_HOME>/run/airlock.lock`) while **always preserving `<AIRLOCK_HOME>/config.yaml`** (`cli.clean.global`)!

## 3. Normative `TIDE v1.0` JSON Schemas for `airlock`

### 3.1 `tide.contract/v1` (`airlock version --contract --json`)

- Root object allows additive future keys (`additionalProperties: true`); every nested object (`tool`, `surfaces`, `surfaces.*`, `paired_skills[]`) enforces `additionalProperties: false`.
- **All 6 `surfaces` keys (`doctor`, `receipt`, `mcp`, `service`, `clean`, `config`) are required.**
- **`onlySupportedKey` constraint:** Because `receipt.supported == false` and `mcp.supported == false`, they MUST be exact `{"supported": false}` with **no sibling keys** (`commands` / `modes` must be omitted!). `doctor.target_flag` MUST be present and set to `null`.
- Exact `airlock` `tide.contract/v1` document:
  ```json
  {
    "schema": "tide.contract/v1",
    "tide_version": "1.0",
    "tool": {
      "name": "airlock",
      "version": "0.1.0",
      "revision": null,
      "target_platform": "darwin/arm64"
    },
    "surfaces": {
      "doctor": {
        "supported": true,
        "target_kind": "none",
        "target_flag": null
      },
      "receipt": {
        "supported": false
      },
      "mcp": {
        "supported": false
      },
      "service": {
        "supported": true,
        "transport": "uds"
      },
      "clean": {
        "supported": true,
        "scopes": ["global"]
      },
      "config": {
        "supported": true
      }
    },
    "paired_skills": [
      {
        "name": "use-airlock",
        "relative_source_dir": "skills/use-airlock",
        "tree_digest": "tide-tree-sha256/v1:<64-lowercase-hex>"
      }
    ],
    "capabilities": [
      "terminal-bridge/v1",
      "herdr-core-sessions/v1",
      "osc-7501-relay/v1",
      "context-refs/v1"
    ],
    "schemas": [
      "tide.contract/v1",
      "tide.doctor/v1",
      "tide.error/v1",
      "airlock.envelope/v1",
      "aquarium.describe/v1",
      "aquarium.operation-manifest/v1"
    ]
  }
  ```

### 3.2 `tide.doctor/v1` (`airlock doctor [--contract] --json`)

- Closed objects (`additionalProperties: false` on root, `tool`, `target`, `checks[]`).
- Exact shape:
  ```json
  {
    "schema": "tide.doctor/v1",
    "tool": {
      "name": "airlock",
      "version": "0.1.0"
    },
    "target": {
      "kind": "none",
      "root": null
    },
    "status": "ready",
    "service_state": "stopped",
    "checks": [
      {
        "id": "uds.socket_path_budget",
        "status": "pass",
        "summary": "resolved socket path is 53 bytes (<= 103-byte macOS sun_path limit)"
      },
      {
        "id": "uds.state_root_permissions",
        "status": "pass",
        "summary": "state root absent or mode 0700 (read-only probe)"
      },
      {
        "id": "herdr.cli_probe",
        "status": "pass",
        "summary": "herdr-core (hc) runtime optional when stopped (or compatible when present)"
      }
    ],
    "remediation": []
  }
  ```
- **Read-only invariant:** `airlock doctor` MUST NOT create `<AIRLOCK_HOME>`, `<AIRLOCK_HOME>/run`, `stepup.key`, or `config.yaml`! If `<AIRLOCK_HOME>` does not exist yet, `uds.state_root_permissions` verifies that the resolved socket path length is `<= 103` bytes and reports `"pass"` without touching disk. Only if `<AIRLOCK_HOME>` already exists with unsafe permissions (e.g., symlink or group/world writable `mode & 0o077 != 0`) or socket path `> 103` bytes does `doctor` report `"fail"` -> `status: "blocked"` (exit `1`).

### 3.3 `tide.error/v1` (Closed 11-Code Enum & Minimal Raw-UTF-8 `QuoteJSON`)

- Exact structure (`additionalProperties: false`):
  `{"schema":"tide.error/v1","tool":{"name":"airlock","version":"0.1.0"},"error":{"code":"<CODE>","message":"<msg <= 512 UTF-8 B>","retryable":false}}`
- Closed `error.code` values: `INVALID_USAGE`, `REPOSITORY_SYMLINKED`, `NOT_A_GIT_REPOSITORY`, `WORKTREE_DIRTY`, `INDEX_UNMERGED`, `SUBJECT_CHANGED`, `RECEIPT_TARGET_EXISTS`, `RECEIPT_WRITE_FAILED`, `RECEIPT_TOO_LARGE`, `SKILL_TREE_UNSAFE`, `INTERNAL_ERROR`.
- Serialize `tide.*` payloads with minimal JSON escaping (`\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`, `\u00xx` for `< 0x20`, preserving raw UTF-8 for `>= 0x20` including `U+2028`/`U+2029` and `< > &`).

## 4. `tide-tree-sha256/v1` Framing and Official Golden Vectors

1. Strip trailing `/` and `/.` from `<skill-root>` (preserving `/`); `lstat(<skill-root>)` must be a regular directory (not a symlink/device), else `SKILL_TREE_UNSAFE`.
2. Walk recursively without following symlinks:
   - Reject non-UTF-8 relative paths (`SKILL_TREE_UNSAFE`).
   - Directory (even if named `.DS_Store`): recurse (empty directories emit no stream entry).
   - Non-regular file (symlink, FIFO, socket, device — **even if named `.DS_Store`**): fail closed with `SKILL_TREE_UNSAFE`.
   - Regular file named `.DS_Store`: skip.
   - Regular file: record `(rel_posix_path, is_exec = (mode & 0o111) != 0, size_int64, sha256_raw_32bytes)`.
3. Sort files bytewise by `rel_posix_path` and hash:
   `ASCII("tide-tree-sha256/v1") || 0x00` + for each file: `uint64_be(len(path)) || path || uint8(is_exec ? 1 : 0) || uint64_be(size) || sha256_32bytes`.
4. Format as `"tide-tree-sha256/v1:" + hex(sha256(stream))`.

| Golden Vector | Contents (`# Example\n\nUse this skill to run the example.\n` = `46` B, sha256 `60dcd905773171c35f4fd599c66f5df11883ac3b8ddb2118fe22c022468e6c70`) | Expected Digest |
| --- | --- | --- |
| `root-without-files` | Empty directory | `tide-tree-sha256/v1:f5b72e52f775da190b9688ecf3521394bd1181907b8685ac7252cb33b59ac7f2` |
| `empty-directories-ignored` | `SKILL.md` (`0644`, `46` B) + empty dirs `empty/`, `outer/inner/` | `tide-tree-sha256/v1:a40ee5d9d7cfdcb00ef9cbf8b900b38383c04f122e06ab8c07c6b597372bb748` |
| `ds-store-files-ignored` | `SKILL.md` (`0644`, `46` B) + `references/notes.md` (`0644`, `9` B `"Example.\n"`) + `.DS_Store` regular files | `tide-tree-sha256/v1:da11f0b929c47c10a2b5bfd626f7ddc90dc0ae7dd9463f7caadd3447a5d8b836` |
| `executable` | `SKILL.md` (`0644`, `46` B) + `scripts/run.sh` (`0755`, `23` B, sha256 `97b29a636d7ddf7bf3567ae4d48c0f2a9b03943fd808b6efbf74f1dd3db131b7`) | `tide-tree-sha256/v1:0e513b7f3e8a84bc19a019ee2edd759f7fb965a840a30d5ec2f2d4715f0f5109` |

## 5. Strict Flat Config Grammar (`<AIRLOCK_HOME>/config.yaml` & Repo `/config.yaml`)

Both `<AIRLOCK_HOME>/config.yaml` (managed by `airlock config <show|init|reset>`) and repository-root `/config.yaml` (test sandbox `isolation_dir`, ignored when `AIRLOCK_IGNORE_LOCAL_CONFIG=1`) use the strict flat `key: value` subset:

- Split on `\n`, strip at most one trailing `\r` (reject remaining `\r` or leading UTF-8 BOM `\uFEFF`), ignore blank lines `^[ \t]*$` and comment lines `^[ \t]*#[^\r\n]*$`.
- Match `^([A-Za-z0-9_.-]+):[ \t]+([^ \t\r\n][^\r\n]*?)[ \t]*$`; reject duplicate keys (whether known or unknown).
- Value forms: double-quoted (`"..."` supporting `\\`, `\"`, `\n`, `\t`), single-quoted (`'...'` literal, no inner `'`), or unquoted scalar not starting with `& * ! [ { | > ' "` and containing no `#`.
- Supported keys in `<AIRLOCK_HOME>/config.yaml` (`mode 0600`, `workspace_roots` removed in `EPIC-005` because `airlock` trusts `herdr`'s native session and workspace project mappings directly):
  - `scrollback_lines`: positive integer `64..10000` (default `500`)
  - `remote_terminal_enabled`: boolean `false | true` (default `false`)
  - `audit_retention_days`: positive integer `1..365` (default `14`)
  - *(Upgrade compatibility note (`EPIC-005`): `config init` / `reset` / `show` emit only the 3 supported keys above; when loading a pre-existing `config.yaml` on disk, the parser silently ignores a legacy `workspace_roots` entry while still rejecting any other unknown key with `ErrInvalidConfig`.)*
