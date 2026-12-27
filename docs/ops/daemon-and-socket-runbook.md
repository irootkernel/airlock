# Local UDS Daemon and Socket Runbook

## Target, Environment, and Symptoms

- **Target:** `airlock` Mac-local UDS bridge daemon (`~/.root-kernel/airlock/run/airlock.sock`).
- **Supported environment:** Apple Silicon macOS (`darwin/arm64`) single-user developer workstation running multi-session `herdr-core` (`hc 0.1.23+`) and optional `Gul` Cockpit.
- **Owner:** Local workstation operator (`Master`).
- **Covered symptoms:**
  1. `airlock doctor` reports `degraded` or `blocked` due to relaxed directory/socket permissions (`!= 0700` / `!= 0600`) or an oversized `AIRLOCK_HOME` socket path (`> 103` bytes).
  2. Stale `airlock.sock` or PID file remains after an unclean host reboot or `SIGKILL`, preventing `airlock daemon start`.
  3. Immediate revocation of active `pane.input` step-up takeover leases is needed without killing running `herdr` agent panes.

## Prerequisites, Authority, and Expected Impact

- **Required authority:** Separate user approval is required before starting, stopping, or restarting the host `airlock` daemon, rotating `stepup.key`, or removing stale runtime files (`ADR-0005`, `ADR-0008`). Automated tests and coding workflows must never execute host daemon mutations automatically.
- **Expected impact:** Restarting `airlock` or rotating `stepup.key` drops active `Gul` read/takeover streams immediately while leaving 100% of underlying `herdr-core` (`hc`) terminal panes and running agent processes untouched.

## Safe Read-Only Diagnosis

Run these non-mutating commands first:

```bash
airlock version
airlock doctor --contract --json
airlock daemon status
```

Inspect file modes and path byte length without reading `stepup.key` contents:

```bash
airlock_home="${AIRLOCK_HOME:-${ROOT_KERNEL_HOME:-$HOME/.root-kernel}/airlock}"
stat -f "%Sp %Su %N" "$airlock_home" "$airlock_home/run" "$airlock_home/run/airlock.sock" "$airlock_home/run/stepup.key" 2>/dev/null || true
printf "%s" "$airlock_home/run/airlock.sock" | wc -c
```

## Bounded Resolution Procedures

### Case A — Permission Drift (`!= 0700` or `!= 0600`)

1. Stop the daemon cleanly if running: `airlock daemon stop`.
2. Restore directory permissions (`chmod 0700 "$airlock_home" "$airlock_home/run"`) and key permissions (`chmod 0600 "$airlock_home/run/stepup.key"`).
3. Start the daemon (`airlock daemon start`) so `airlock.sock` is recreated with `0600`.

### Case B — Stale Socket After Crash

1. Preview stale runtime cleanup without mutating files: `airlock clean --all --dry-run`.
2. Confirm zero live `airlock daemon run` process owns the lock, then execute `airlock clean --all` followed by `airlock daemon start`.

### Case C — Emergency Step-Up Lease Revocation (`stepup.key` Rotation)

1. Stop the daemon (`airlock daemon stop`), remove `"$airlock_home/run/stepup.key"`, and start the daemon (`airlock daemon start`) to mint a fresh `32`-byte `0600` HMAC key, invalidating all prior step-up tokens immediately.

## Success Verification, Rollback, and Escalation

- **Success checks:** `airlock doctor` reports `ready (service: running)` (or `ready (service: stopped)` if intentionally left idle) with `[pass] uds.state_root_permissions` and `[pass] herdr.cli_probe`.
- **Failure recovery & escalation:** If `herdr-core` (`hc`) itself is unreachable or below minimum version, leave `airlock` stopped (`Absence Never Blocks`) and escalate `hc` runtime updates to `Master` outside Airlock's installation scope. When `session.create` or `session.delete` reports `500 AUDIT_WRITE_FAILED`, verify `<AIRLOCK_HOME>/logs` (`0700`) and `<AIRLOCK_HOME>/logs/takeover-audit.jsonl` (`0600`, non-symlink) ownership and free disk space.
