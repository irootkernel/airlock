# CLI and Daemon Entrypoint Guidance (`cmd/`)

This directory guide covers the process composition root under `cmd/airlock/`. Repository-wide workflow, approval, commit-attribution, and release rules remain in root [`AGENTS.md`](../AGENTS.md).

## Area-to-Canonical-Document Map

| Path under `cmd/` | Responsibility | Canonical Authorities |
| --- | --- | --- |
| `airlock/main.go` | Thin CLI and daemon process composition root binding `os.Args`, `os.Stdout`, `os.Stderr`, and exit status (`0`/`1`/`2`) to `internal/cli` | [CLI, daemon, and TIDE contract](../docs/specs/cli-daemon-and-tide-contract.md), [Architecture](../docs/architecture/README.md#package-responsibilities) |

## Local Working Rules

- **Thin composition root:** Keep `cmd/airlock/main.go` free of socket binds, global singletons, or hardcoded `$HOME` reads so `internal/...` suites test all daemon, security, and CLI behavior in-process (`AQTEST-004`).
- **Zero TCP listeners & zero MCP (`D53`, `ADR-0002`):** Never bind `net.Listen("tcp", ...)` or expose a stdio MCP server from `cmd/airlock`.
