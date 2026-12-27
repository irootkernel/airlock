# Paired Agent Skill Maintainer Guidance (`skills/`)

This directory guide covers the distributed Agent Skill subtree under `skills/use-airlock/`. It sits one level above `skills/use-airlock/` so maintainer instructions never ship inside `~/.agents/skills/use-airlock/` or alter its `tide-tree-sha256/v1` digest.

Repository-wide workflow, approval, commit-attribution, and release rules remain in root [`AGENTS.md`](../AGENTS.md).

## Area-to-Canonical-Document Map

| Path under `skills/` | Responsibility | Canonical Authorities |
| --- | --- | --- |
| `use-airlock/SKILL.md` | Concise (`< 10,000` B) Agent Skill entrypoint teaching coding agents how to inspect `airlock` readiness, daemon status, and `I5` `context_refs` | [CLI, daemon, and TIDE contract](../docs/specs/cli-daemon-and-tide-contract.md) |
| `use-airlock/references/commands.md` | `TIDE-CLI` subcommand reference (`version`, `doctor`, `config`, `daemon`, `context`, `clean`) | [CLI, daemon, and TIDE contract](../docs/specs/cli-daemon-and-tide-contract.md) |
| `use-airlock/references/security-and-osc7501.md` | `0600` UDS / `stepup.key` security boundaries, `OSC 7501` states, and non-invasive `herdr` lifecycle rules | [UDS operations and OSC 7501 relay](../docs/specs/uds-operations-and-osc7501.md), [Step-up and takeover security](../docs/specs/stepup-and-takeover-security.md) |

## Local Working Rules

- **Standalone link containment:** Every relative link inside `skills/use-airlock/**` must resolve strictly within `skills/use-airlock/` (enforced by [`scripts/check_markdown_links.py`](../scripts/check_markdown_links.py)).
- **LF line endings & zero symlinks:** Enforced by [`.gitattributes`](../.gitattributes) for cross-platform `tide-tree-sha256/v1` reproducibility.
