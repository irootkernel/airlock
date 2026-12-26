package security

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"airlock/internal/config"
)

// AuditEvent constants define the closed lifecycle event vocabulary for takeover-audit.jsonl.
const (
	AuditLeaseAcquired  = "lease_acquired"
	AuditLeasePreempted = "lease_preempted"
	AuditLeaseReleased  = "lease_released"
	AuditLeaseExpired   = "lease_expired"
	AuditLeaseDenied    = "lease_denied"
	AuditInputRelayed   = "input_relayed"
	AuditResizeRelayed  = "resize_relayed"
	AuditPaneCreated    = "pane_created"
	AuditSessionCreated = "session_created"
	AuditSessionDeleted = "session_deleted"
)

// AuditEntry represents a single redacted JSON line in <AIRLOCK_HOME>/logs/takeover-audit.jsonl.
// Raw keystroke bytes (data_b64), shell command arguments, stepup_token strings, and stepup.key secrets are structurally excluded.
type AuditEntry struct {
	TS             string `json:"ts"`
	Event          string `json:"event"`
	PaneID         string `json:"pane_id"`
	PaneGeneration uint64 `json:"pane_generation"`
	SessionID      string `json:"session_id,omitempty"`
	LeaseID        string `json:"lease_id,omitempty"`
	PrincipalRef   string `json:"principal_ref,omitempty"`
	Origin         string `json:"origin,omitempty"`
	ByteCount      *int   `json:"byte_count,omitempty"`
	Cols           *int   `json:"cols,omitempty"`
	Rows           *int   `json:"rows,omitempty"`
	Mode           string `json:"mode,omitempty"`
	Forced         *bool  `json:"forced,omitempty"`
}

// AuditLogger appends redacted takeover lifecycle records to a 0600 JSONL file (or in-memory sink in unit tests).
type AuditLogger struct {
	mu      sync.Mutex
	logPath string
	memory  []AuditEntry
}

// NewFileAuditLogger creates an AuditLogger backed by <AIRLOCK_HOME>/logs/takeover-audit.jsonl (mode 0600).
func NewFileAuditLogger(logPath string) *AuditLogger {
	return &AuditLogger{logPath: logPath}
}

// NewMemoryAuditLogger creates an in-memory AuditLogger for pure unit tests.
func NewMemoryAuditLogger() *AuditLogger {
	return &AuditLogger{}
}

// Entries returns a copy of in-memory recorded entries (for unit tests).
func (l *AuditLogger) Entries() []AuditEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]AuditEntry, len(l.memory))
	copy(out, l.memory)
	return out
}

// Append writes entry atomically as one compact JSON line to takeover-audit.jsonl (0600) without following symlinks.
func (l *AuditLogger) Append(entry AuditEntry) error {
	raw, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshal takeover audit entry: %w", err)
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.logPath == "" {
		l.memory = append(l.memory, entry)
		return nil
	}

	logsDir := filepath.Dir(l.logPath)
	if err := config.EnsurePrivateDir(logsDir); err != nil {
		return err
	}
	if st, statErr := os.Lstat(l.logPath); statErr == nil {
		if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("%w: unsafe takeover-audit.jsonl %s", config.ErrUnsafeStatePath, l.logPath)
		}
	}

	f, err := os.OpenFile(l.logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("open takeover-audit.jsonl: %w", err)
	}
	defer func() { _ = f.Close() }()

	if err := f.Chmod(0o600); err != nil {
		return fmt.Errorf("chmod 0600 takeover-audit.jsonl: %w", err)
	}
	if _, err := f.Write(append(raw, '\n')); err != nil {
		return fmt.Errorf("append takeover-audit.jsonl: %w", err)
	}
	return nil
}
