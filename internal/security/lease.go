package security

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"sync"
	"time"
)

// Lease describes an active exclusive single-writer terminal takeover lease on one pane.
type Lease struct {
	LeaseID         string
	PaneID          string
	PaneGeneration  uint64
	PrincipalRef    string
	ClientSessionID string
	Origin          string
	IssuedAt        int64
	ExpiresAt       time.Time
}

// TakeoverSnapshot reports public lock state for PaneSummary and pane.watch status events.
type TakeoverSnapshot struct {
	Locked    bool
	LeaseID   *string
	ExpiresAt *string
}

// StatusChangeCallback notifies UDS pane.watch streams whenever a pane's takeover lock state changes.
type StatusChangeCallback func(paneID string, paneGeneration uint64, snapshot TakeoverSnapshot)

// AcquireParams specifies inputs for Acquire.
type AcquireParams struct {
	PaneID                string
	RequestedGeneration   uint64
	LiveGeneration        uint64
	StepupToken           string
	ForcePreempt          bool
	HeaderPrincipalRef    string
	HeaderOrigin          string
	RemoteTerminalEnabled bool
}

// MutationAuthParams specifies per-call re-verification inputs for AuthorizeInput and AuthorizeResize.
type MutationAuthParams struct {
	PaneID                string
	LeaseID               string
	RequestedGeneration   uint64
	LiveGeneration        uint64
	StepupToken           string
	HeaderPrincipalRef    string
	HeaderOrigin          string
	RemoteTerminalEnabled bool
}

type activeLeaseRecord struct {
	lease Lease
	timer Timer
}

// LeaseManager arbitrates single-writer takeover leases, schedules immediate expiry revocation,
// and records redacted takeover-audit.jsonl entries without ever terminating underlying herdr sessions.
type LeaseManager struct {
	verifier *Verifier
	clock    Clock
	audit    *AuditLogger
	onChange StatusChangeCallback

	mu     sync.Mutex
	leases map[string]*activeLeaseRecord
	closed bool
}

// NewLeaseManager constructs a thread-safe single-writer LeaseManager.
func NewLeaseManager(verifier *Verifier, clock Clock, audit *AuditLogger, onChange StatusChangeCallback) *LeaseManager {
	if clock == nil {
		clock = RealClock{}
	}
	if audit == nil {
		audit = NewMemoryAuditLogger()
	}
	return &LeaseManager{
		verifier: verifier,
		clock:    clock,
		audit:    audit,
		onChange: onChange,
		leases:   make(map[string]*activeLeaseRecord),
	}
}

// Lookup returns the public TakeoverSnapshot for (paneID, liveGeneration), sweeping expired/stale leases.
func (m *LeaseManager) Lookup(paneID string, liveGeneration uint64) TakeoverSnapshot {
	now := m.clock.Now()
	var expiredEntry *AuditEntry

	m.mu.Lock()
	rec, ok := m.leases[paneID]
	if !ok {
		m.mu.Unlock()
		return TakeoverSnapshot{Locked: false}
	}
	if !now.Before(rec.lease.ExpiresAt) || (liveGeneration != 0 && rec.lease.PaneGeneration != liveGeneration) {
		if rec.timer != nil {
			rec.timer.Stop()
		}
		delete(m.leases, paneID)
		if !now.Before(rec.lease.ExpiresAt) {
			expiredEntry = &AuditEntry{
				TS:             now.UTC().Format(time.RFC3339),
				Event:          AuditLeaseExpired,
				PaneID:         rec.lease.PaneID,
				PaneGeneration: rec.lease.PaneGeneration,
				LeaseID:        rec.lease.LeaseID,
				PrincipalRef:   rec.lease.PrincipalRef,
				Origin:         rec.lease.Origin,
			}
		}
		m.mu.Unlock()
		if expiredEntry != nil {
			_ = m.audit.Append(*expiredEntry)
		}
		return TakeoverSnapshot{Locked: false}
	}
	id := rec.lease.LeaseID
	exp := rec.lease.ExpiresAt.UTC().Format(time.RFC3339)
	m.mu.Unlock()
	return TakeoverSnapshot{
		Locked:    true,
		LeaseID:   &id,
		ExpiresAt: &exp,
	}
}

// Acquire validates the step-up token and arbitrates exclusive single-writer takeover on p.PaneID.
func (m *LeaseManager) Acquire(p AcquireParams) (Lease, error) {
	if p.RequestedGeneration == 0 || p.RequestedGeneration != p.LiveGeneration {
		return Lease{}, ErrPaneGenerationMismatch
	}

	claims, err := m.verifier.Verify(VerifyParams{
		Token:                 p.StepupToken,
		ExpectedPaneID:        p.PaneID,
		LivePaneGeneration:    p.LiveGeneration,
		HeaderPrincipalRef:    p.HeaderPrincipalRef,
		HeaderOrigin:          p.HeaderOrigin,
		RemoteTerminalEnabled: p.RemoteTerminalEnabled,
	})
	if err != nil {
		return Lease{}, err
	}

	now := m.clock.Now()
	maxExpUnix := now.Unix() + MaxStepupTTLSeconds
	expUnix := claims.ExpiresAt
	if expUnix > maxExpUnix {
		expUnix = maxExpUnix
	}
	expiresAt := time.Unix(expUnix, 0).UTC()
	if !now.Before(expiresAt) {
		return Lease{}, ErrStepupExpired
	}

	var (
		auditEntries []AuditEntry
		notifySnap   *TakeoverSnapshot
	)

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return Lease{}, ErrStepupRequired
	}

	// Sweep expired or stale-generation incumbent first.
	if inc, ok := m.leases[p.PaneID]; ok {
		if !now.Before(inc.lease.ExpiresAt) || inc.lease.PaneGeneration != p.LiveGeneration {
			if inc.timer != nil {
				inc.timer.Stop()
			}
			delete(m.leases, p.PaneID)
			if !now.Before(inc.lease.ExpiresAt) {
				auditEntries = append(auditEntries, AuditEntry{
					TS:             now.UTC().Format(time.RFC3339),
					Event:          AuditLeaseExpired,
					PaneID:         inc.lease.PaneID,
					PaneGeneration: inc.lease.PaneGeneration,
					LeaseID:        inc.lease.LeaseID,
					PrincipalRef:   inc.lease.PrincipalRef,
					Origin:         inc.lease.Origin,
				})
			}
		}
	}

	eventType := AuditLeaseAcquired
	if inc, ok := m.leases[p.PaneID]; ok {
		sameHolder := inc.lease.ClientSessionID == claims.ClientSessionID && inc.lease.PrincipalRef == claims.PrincipalRef
		if !sameHolder {
			if !p.ForcePreempt || claims.IssuedAt <= inc.lease.IssuedAt {
				denied := AuditEntry{
					TS:             now.UTC().Format(time.RFC3339),
					Event:          AuditLeaseDenied,
					PaneID:         p.PaneID,
					PaneGeneration: p.LiveGeneration,
					LeaseID:        inc.lease.LeaseID,
					PrincipalRef:   claims.PrincipalRef,
					Origin:         claims.Origin,
				}
				m.mu.Unlock()
				_ = m.audit.Append(denied)
				return Lease{}, ErrTakeoverLocked
			}
			// Preempt incumbent lease because force_preempt == true and incoming issued_at is strictly newer.
			if inc.timer != nil {
				inc.timer.Stop()
			}
			delete(m.leases, p.PaneID)
			eventType = AuditLeasePreempted
		} else {
			if inc.timer != nil {
				inc.timer.Stop()
			}
			delete(m.leases, p.PaneID)
		}
	}

	newLease := Lease{
		LeaseID:         newLeaseID(),
		PaneID:          p.PaneID,
		PaneGeneration:  p.LiveGeneration,
		PrincipalRef:    claims.PrincipalRef,
		ClientSessionID: claims.ClientSessionID,
		Origin:          claims.Origin,
		IssuedAt:        claims.IssuedAt,
		ExpiresAt:       expiresAt,
	}

	ttl := expiresAt.Sub(now)
	leaseIDCopy := newLease.LeaseID
	paneIDCopy := newLease.PaneID
	timer := m.clock.AfterFunc(ttl, func() {
		m.expireByTimer(paneIDCopy, leaseIDCopy)
	})
	m.leases[p.PaneID] = &activeLeaseRecord{
		lease: newLease,
		timer: timer,
	}

	expStr := newLease.ExpiresAt.UTC().Format(time.RFC3339)
	snap := TakeoverSnapshot{
		Locked:    true,
		LeaseID:   &leaseIDCopy,
		ExpiresAt: &expStr,
	}
	notifySnap = &snap
	auditEntries = append(auditEntries, AuditEntry{
		TS:             now.UTC().Format(time.RFC3339),
		Event:          eventType,
		PaneID:         newLease.PaneID,
		PaneGeneration: newLease.PaneGeneration,
		LeaseID:        newLease.LeaseID,
		PrincipalRef:   newLease.PrincipalRef,
		Origin:         newLease.Origin,
	})
	m.mu.Unlock()

	for _, ae := range auditEntries {
		_ = m.audit.Append(ae)
	}
	if m.onChange != nil && notifySnap != nil {
		m.onChange(newLease.PaneID, newLease.PaneGeneration, *notifySnap)
	}
	return newLease, nil
}

func (m *LeaseManager) expireByTimer(paneID, leaseID string) {
	now := m.clock.Now()
	m.mu.Lock()
	rec, ok := m.leases[paneID]
	if !ok || rec.lease.LeaseID != leaseID {
		m.mu.Unlock()
		return
	}
	gen := rec.lease.PaneGeneration
	entry := AuditEntry{
		TS:             now.UTC().Format(time.RFC3339),
		Event:          AuditLeaseExpired,
		PaneID:         rec.lease.PaneID,
		PaneGeneration: gen,
		LeaseID:        rec.lease.LeaseID,
		PrincipalRef:   rec.lease.PrincipalRef,
		Origin:         rec.lease.Origin,
	}
	delete(m.leases, paneID)
	m.mu.Unlock()

	_ = m.audit.Append(entry)
	if m.onChange != nil {
		m.onChange(paneID, gen, TakeoverSnapshot{Locked: false})
	}
}

// VerifyActiveMutation re-verifies stepup_token, active lease ownership, TTL, and live pane_generation on every input/resize call.
func (m *LeaseManager) VerifyActiveMutation(p MutationAuthParams) (Lease, error) {
	if p.RequestedGeneration == 0 || p.RequestedGeneration != p.LiveGeneration {
		return Lease{}, ErrPaneGenerationMismatch
	}
	if p.LeaseID == "" {
		return Lease{}, ErrStepupRequired
	}

	claims, err := m.verifier.Verify(VerifyParams{
		Token:                 p.StepupToken,
		ExpectedPaneID:        p.PaneID,
		LivePaneGeneration:    p.LiveGeneration,
		HeaderPrincipalRef:    p.HeaderPrincipalRef,
		HeaderOrigin:          p.HeaderOrigin,
		RemoteTerminalEnabled: p.RemoteTerminalEnabled,
	})
	if err != nil {
		return Lease{}, err
	}

	now := m.clock.Now()
	m.mu.Lock()
	rec, ok := m.leases[p.PaneID]
	if !ok {
		m.mu.Unlock()
		return Lease{}, ErrStepupRequired
	}
	if !now.Before(rec.lease.ExpiresAt) {
		if rec.timer != nil {
			rec.timer.Stop()
		}
		expired := rec.lease
		delete(m.leases, p.PaneID)
		m.mu.Unlock()

		_ = m.audit.Append(AuditEntry{
			TS:             now.UTC().Format(time.RFC3339),
			Event:          AuditLeaseExpired,
			PaneID:         expired.PaneID,
			PaneGeneration: expired.PaneGeneration,
			LeaseID:        expired.LeaseID,
			PrincipalRef:   expired.PrincipalRef,
			Origin:         expired.Origin,
		})
		if m.onChange != nil {
			m.onChange(expired.PaneID, expired.PaneGeneration, TakeoverSnapshot{Locked: false})
		}
		return Lease{}, ErrStepupExpired
	}

	if rec.lease.PaneGeneration != p.LiveGeneration {
		if rec.timer != nil {
			rec.timer.Stop()
		}
		staleGen := rec.lease.PaneGeneration
		delete(m.leases, p.PaneID)
		m.mu.Unlock()
		if m.onChange != nil {
			m.onChange(p.PaneID, staleGen, TakeoverSnapshot{Locked: false})
		}
		return Lease{}, ErrPaneGenerationMismatch
	}

	if rec.lease.LeaseID != p.LeaseID ||
		rec.lease.ClientSessionID != claims.ClientSessionID ||
		rec.lease.PrincipalRef != claims.PrincipalRef {
		m.mu.Unlock()
		return Lease{}, ErrStepupRequired
	}

	leaseCopy := rec.lease
	m.mu.Unlock()
	return leaseCopy, nil
}

// RecordInputRelayed appends a byte_count-only audit log entry (never recording raw keystroke bytes).
func (m *LeaseManager) RecordInputRelayed(lease Lease, byteCount int) error {
	bc := byteCount
	return m.audit.Append(AuditEntry{
		TS:             m.clock.Now().UTC().Format(time.RFC3339),
		Event:          AuditInputRelayed,
		PaneID:         lease.PaneID,
		PaneGeneration: lease.PaneGeneration,
		LeaseID:        lease.LeaseID,
		PrincipalRef:   lease.PrincipalRef,
		Origin:         lease.Origin,
		ByteCount:      &bc,
	})
}

// RecordResizeRelayed appends a cols/rows audit log entry.
func (m *LeaseManager) RecordResizeRelayed(lease Lease, cols, rows int) error {
	c, r := cols, rows
	return m.audit.Append(AuditEntry{
		TS:             m.clock.Now().UTC().Format(time.RFC3339),
		Event:          AuditResizeRelayed,
		PaneID:         lease.PaneID,
		PaneGeneration: lease.PaneGeneration,
		LeaseID:        lease.LeaseID,
		PrincipalRef:   lease.PrincipalRef,
		Origin:         lease.Origin,
		Cols:           &c,
		Rows:           &r,
	})
}

// VerifyCreate validates a pane.create stepup_token against the 6 execution-determining creation fields.
func (m *LeaseManager) VerifyCreate(p VerifyCreateParams) (CreateStepupClaims, error) {
	return m.verifier.VerifyCreate(p)
}

// ConsumeCreateNonce atomically consumes a pane.create token nonce right before spawning the target pane.
func (m *LeaseManager) ConsumeCreateNonce(nonce string, expiresAt int64) error {
	return m.verifier.ConsumeNonce(nonce, expiresAt)
}

// ConsumeNonce atomically consumes a one-time step-up token nonce right before executing the operation.
func (m *LeaseManager) ConsumeNonce(nonce string, expiresAt int64) error {
	return m.verifier.ConsumeNonce(nonce, expiresAt)
}

// VerifySessionCreate validates a session.create stepup_token against the expected session_name and socket path budget.
func (m *LeaseManager) VerifySessionCreate(p VerifySessionCreateParams) (SessionCreateStepupClaims, error) {
	return m.verifier.VerifySessionCreate(p)
}

// VerifySessionDelete validates a session.delete stepup_token against the expected (session_id, mode, force) tuple.
func (m *LeaseManager) VerifySessionDelete(p VerifySessionDeleteParams) (SessionDeleteStepupClaims, error) {
	return m.verifier.VerifySessionDelete(p)
}

// RecordPaneCreated appends a redacted pane_created audit entry without command arguments, cwd, or stepup_token.
func (m *LeaseManager) RecordPaneCreated(paneID string, paneGeneration uint64, sessionID, principalRef, origin string) error {
	return m.audit.Append(AuditEntry{
		TS:             m.clock.Now().UTC().Format(time.RFC3339),
		Event:          AuditPaneCreated,
		PaneID:         paneID,
		PaneGeneration: paneGeneration,
		SessionID:      sessionID,
		PrincipalRef:   principalRef,
		Origin:         origin,
	})
}

// RecordSessionCreated appends a redacted session_created audit entry without stepup_token or stepup.key material.
func (m *LeaseManager) RecordSessionCreated(sessionID, principalRef, origin string) error {
	return m.audit.Append(AuditEntry{
		TS:           m.clock.Now().UTC().Format(time.RFC3339),
		Event:        AuditSessionCreated,
		SessionID:    sessionID,
		PrincipalRef: principalRef,
		Origin:       origin,
	})
}

// RecordSessionDeleted appends a redacted session_deleted audit entry with mode and forced fields.
func (m *LeaseManager) RecordSessionDeleted(sessionID, mode string, forced bool, principalRef, origin string) error {
	f := forced
	return m.audit.Append(AuditEntry{
		TS:           m.clock.Now().UTC().Format(time.RFC3339),
		Event:        AuditSessionDeleted,
		SessionID:    sessionID,
		Mode:         mode,
		Forced:       &f,
		PrincipalRef: principalRef,
		Origin:       origin,
	})
}

// Release idempotently releases an active lease matching leaseID or headerPrincipalRef without touching herdr/hc.
func (m *LeaseManager) Release(paneID, leaseID, headerPrincipalRef string) (bool, error) {
	now := m.clock.Now()
	m.mu.Lock()
	rec, ok := m.leases[paneID]
	if !ok {
		m.mu.Unlock()
		return false, nil
	}
	if !now.Before(rec.lease.ExpiresAt) {
		if rec.timer != nil {
			rec.timer.Stop()
		}
		delete(m.leases, paneID)
		m.mu.Unlock()
		return false, nil
	}

	authorized := false
	if leaseID != "" && leaseID == rec.lease.LeaseID {
		authorized = true
	} else if leaseID == "" && headerPrincipalRef != "" && headerPrincipalRef == rec.lease.PrincipalRef {
		authorized = true
	}
	if !authorized {
		m.mu.Unlock()
		return false, ErrStepupRequired
	}

	if rec.timer != nil {
		rec.timer.Stop()
	}
	released := rec.lease
	delete(m.leases, paneID)
	m.mu.Unlock()

	_ = m.audit.Append(AuditEntry{
		TS:             now.UTC().Format(time.RFC3339),
		Event:          AuditLeaseReleased,
		PaneID:         released.PaneID,
		PaneGeneration: released.PaneGeneration,
		LeaseID:        released.LeaseID,
		PrincipalRef:   released.PrincipalRef,
		Origin:         released.Origin,
	})
	if m.onChange != nil {
		m.onChange(released.PaneID, released.PaneGeneration, TakeoverSnapshot{Locked: false})
	}
	return true, nil
}

// FlushIncompatible revokes active leases that violate newly reloaded remote_terminal_enabled or an optional isPaneAllowed predicate.
func (m *LeaseManager) FlushIncompatible(remoteEnabled bool, isPaneAllowed func(paneID string) bool) {
	now := m.clock.Now()
	m.mu.Lock()
	var revoked []Lease
	for paneID, rec := range m.leases {
		disallowedRemote := !remoteEnabled && rec.lease.Origin == "remote"
		disallowedScope := isPaneAllowed != nil && !isPaneAllowed(paneID)
		if disallowedRemote || disallowedScope {
			if rec.timer != nil {
				rec.timer.Stop()
			}
			revoked = append(revoked, rec.lease)
			delete(m.leases, paneID)
		}
	}
	m.mu.Unlock()

	for _, rel := range revoked {
		_ = m.audit.Append(AuditEntry{
			TS:             now.UTC().Format(time.RFC3339),
			Event:          AuditLeaseReleased,
			PaneID:         rel.PaneID,
			PaneGeneration: rel.PaneGeneration,
			LeaseID:        rel.LeaseID,
			PrincipalRef:   rel.PrincipalRef,
			Origin:         rel.Origin,
		})
		if m.onChange != nil {
			m.onChange(rel.PaneID, rel.PaneGeneration, TakeoverSnapshot{Locked: false})
		}
	}
}

// Close stops all outstanding lease expiry timers cleanly on daemon shutdown without touching herdr/hc.
func (m *LeaseManager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	for paneID, rec := range m.leases {
		if rec.timer != nil {
			rec.timer.Stop()
		}
		delete(m.leases, paneID)
	}
	return nil
}

func newLeaseID() string {
	var b [8]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "lease_0000000000000000"
	}
	return "lease_" + hex.EncodeToString(b[:])
}
