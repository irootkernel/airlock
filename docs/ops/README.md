# Airlock Operations

This directory owns **AS-IS** operator runbooks for Airlock's Mac-local Unix domain socket (`UDS`) daemon and the normative repository release policy designated by root [`AGENTS.md`](../../AGENTS.md).

## Current Operational Surface

Unlike stateless CLIs, `airlock` includes an optional Mac-local background UDS daemon (`airlock daemon run`, `surfaces.service: {"supported": true, "transport": "uds"}`). Its operational surface consists of:

- **State & runtime home:** `${AIRLOCK_HOME:-${ROOT_KERNEL_HOME:-~/.root-kernel}/airlock}` (`mode 0700`).
- **Local UDS endpoint:** `<AIRLOCK_HOME>/run/airlock.sock` (`mode 0600`, ~`51` bytes <= macOS `103`-byte `sun_path` limit, `peer_check: "uid"`, zero TCP/external ports per Gul `D53`).
- **Step-up HMAC shared secret:** `<AIRLOCK_HOME>/run/stepup.key` (`mode 0600`, `32`-byte local key shared solely with same-UID `Gul` on the local Mac).
- **Local takeover & session audit log:** `<AIRLOCK_HOME>/logs/takeover-audit.jsonl` (`mode 0600`, recording redacted takeover, pane, and session lifecycle metadata without raw keystroke contents; session audit write failures return `500 AUDIT_WRITE_FAILED`).
- **Upstream local dependency:** Host multi-session `herdr-core` (`hc 0.1.23+`) processes under `${XDG_STATE_HOME:-~/.local/state}/herdr-core/<name>/` (never owned or terminated on daemon restart).

## Operations Runbooks and Policy

| Document | Scope and Ownership |
| --- | --- |
| [Local UDS daemon and socket runbook](daemon-and-socket-runbook.md) | Safe read-only diagnosis, stale socket/PID cleanup, `0700`/`0600` permission repair, and emergency step-up lease revocation without disturbing `herdr` sessions |
| [Release policy](release-policy.md) | Normative repository release policy designated by root `AGENTS.md`: SemVer rules, `CHANGELOG.md` settlement, `make test` + `make test-deploy` + `tide check` (`tide` `v0.1.0`) gates, and Dual-Window Aquarium/Gul onboarding |

## Runbook Requirements

Every runbook in this directory states its target, supported environment, symptoms, prerequisites/authority, safe read-only diagnosis, bounded recovery steps, verification checks, and rollback/escalation path. Never record live `stepup.key` bytes, session tokens, or private terminal contents in documentation.
