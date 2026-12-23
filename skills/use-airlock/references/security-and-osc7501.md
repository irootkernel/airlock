# Airlock Security Boundaries and `OSC 7501` Relay

## Defense-in-Depth Summary

- **Mac-Local UDS Only (`D53`):** `<AIRLOCK_HOME>/run/airlock.sock` (`mode 0600`, `< 103`-byte `sun_path`) enforces same-UID `LOCAL_PEERCRED` verification (`peer_check: "uid"`) with zero TCP/HTTP ports.
- **Scoped Pane Visibility:** Exposes only registered workspace panes and agent-allocated panes (`hc` / `--subagent-pane`), excluding arbitrary interactive root shells.
- **Read-Only Default & HMAC Step-Up Takeover:** `pane.watch` is strictly read-only. Interactive `pane.input` / `pane.resize` requires an unexpired (`<= 300s`) HMAC-SHA256 token signed with `<AIRLOCK_HOME>/run/stepup.key` (`0600`) binding `pane_id` and `pane_generation`, single-writer takeover exclusivity, and zero reconnect keystroke replay.
- **Observation-Only Metadata:** `OSC 7501` states (`idle`, `working`, `blocked`, `done`, `error`, `unknown`) and `I5` `context_refs` (`aq:podway:session:*`, `aq:sorage:channel:*`, `aq:aquarium:epic:*`) are untrusted display metadata and never confer access rights.
