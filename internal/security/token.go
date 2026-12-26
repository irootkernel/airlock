package security

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"slices"
	"strings"
	"sync"

	"airlock/internal/config"
)

const (
	// MaxStepupTTLSeconds is the hard 5-minute (300s) Gul D47 step-up token lifetime ceiling.
	MaxStepupTTLSeconds int64 = 300
	// MaxClockSkewSeconds is the maximum tolerated future issued_at clock skew.
	MaxClockSkewSeconds int64 = 5
	stepupSigningPrefix       = "airlock.stepup/v1."

	// OperationPaneTakeover is the default operation bound to existing-pane takeover/input/resize tokens.
	OperationPaneTakeover = "pane.takeover"
	// OperationPaneCreate is the closed operation identifier bound to user-authorized POST /api/v1/panes tokens.
	OperationPaneCreate = "pane.create"
	// OperationSessionCreate is the closed operation identifier bound to user-authorized POST /api/v1/sessions tokens.
	OperationSessionCreate = "session.create"
	// OperationSessionDelete is the closed operation identifier bound to user-authorized DELETE /api/v1/sessions/{session_id} tokens.
	OperationSessionDelete = "session.delete"
)

var (
	// ErrStepupRequired indicates a missing, malformed, bad-signature, skewed, replayed, or mismatched stepup_token (403 STEPUP_REQUIRED).
	ErrStepupRequired = errors.New("valid step-up HMAC token required")
	// ErrStepupExpired indicates an otherwise valid stepup_token or takeover lease has reached expires_at (403 STEPUP_EXPIRED).
	ErrStepupExpired = errors.New("step-up token or takeover lease expired")
	// ErrRemoteTerminalDisabled indicates a remote origin token/request while remote_terminal_enabled is false (403 REMOTE_TERMINAL_DISABLED).
	ErrRemoteTerminalDisabled = errors.New("remote terminal takeover is disabled")
	// ErrPaneGenerationMismatch indicates pane_generation does not match the live herdr pane (409 PANE_GENERATION_MISMATCH).
	ErrPaneGenerationMismatch = errors.New("pane_generation mismatch")
	// ErrTakeoverLocked indicates another client session holds an active single-writer takeover lease (409 TAKEOVER_LOCKED).
	ErrTakeoverLocked = errors.New("pane takeover locked by another active session")
	// ErrDefaultSessionProtected indicates an attempt to delete the protected default herdr-core session (403 DEFAULT_SESSION_PROTECTED).
	ErrDefaultSessionProtected = errors.New("default herdr-core session cannot be deleted")

	// SessionNameRe matches valid dot-free herdr-core session names (max 28 chars, lowercase alphanumeric start).
	SessionNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,27}$`)

	tokenPrincipalRe     = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}:[A-Za-z0-9_-]{16,128}$`)
	tokenClientSessionRe = regexp.MustCompile(`^[A-Za-z0-9_-]{8,128}$`)
	tokenNonceRe         = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)
)

// IsDefaultSessionIdentifier reports whether raw refers to the protected default herdr-core session.
func IsDefaultSessionIdentifier(raw string) bool {
	switch strings.TrimSpace(raw) {
	case "default", "core:default", "default.sock", "core:default.sock":
		return true
	default:
		return false
	}
}

// StepupClaims represents the verified payload of an airlock.stepup/v1 takeover HMAC token.
type StepupClaims struct {
	V               int    `json:"v"`
	Operation       string `json:"operation,omitempty"`
	PaneID          string `json:"pane_id"`
	PaneGeneration  uint64 `json:"pane_generation"`
	PrincipalRef    string `json:"principal_ref"`
	ClientSessionID string `json:"client_session_id"`
	Origin          string `json:"origin"`
	IssuedAt        int64  `json:"issued_at"`
	ExpiresAt       int64  `json:"expires_at"`
	Nonce           string `json:"nonce"`
}

// CreateStepupClaims represents the verified payload of an airlock.stepup/v1 pane.create HMAC token.
type CreateStepupClaims struct {
	V               int      `json:"v"`
	Operation       string   `json:"operation"`
	SessionID       string   `json:"session_id"`
	WorkspaceID     string   `json:"workspace_id"`
	TargetPaneID    string   `json:"target_pane_id"`
	Mode            string   `json:"mode"`
	Cwd             string   `json:"cwd"`
	Command         []string `json:"command"`
	PrincipalRef    string   `json:"principal_ref"`
	ClientSessionID string   `json:"client_session_id"`
	Origin          string   `json:"origin"`
	IssuedAt        int64    `json:"issued_at"`
	ExpiresAt       int64    `json:"expires_at"`
	Nonce           string   `json:"nonce"`
}

// SessionCreateStepupClaims represents the verified payload of an airlock.stepup/v1 session.create HMAC token.
type SessionCreateStepupClaims struct {
	V               int    `json:"v"`
	Operation       string `json:"operation"`
	SessionName     string `json:"session_name"`
	PrincipalRef    string `json:"principal_ref"`
	ClientSessionID string `json:"client_session_id"`
	Origin          string `json:"origin"`
	IssuedAt        int64  `json:"issued_at"`
	ExpiresAt       int64  `json:"expires_at"`
	Nonce           string `json:"nonce"`
}

// SessionDeleteStepupClaims represents the verified payload of an airlock.stepup/v1 session.delete HMAC token.
type SessionDeleteStepupClaims struct {
	V               int    `json:"v"`
	Operation       string `json:"operation"`
	SessionID       string `json:"session_id"`
	Mode            string `json:"mode"`
	Force           bool   `json:"force"`
	PrincipalRef    string `json:"principal_ref"`
	ClientSessionID string `json:"client_session_id"`
	Origin          string `json:"origin"`
	IssuedAt        int64  `json:"issued_at"`
	ExpiresAt       int64  `json:"expires_at"`
	Nonce           string `json:"nonce"`
}

type strictWireClaims struct {
	V               *int    `json:"v"`
	Operation       *string `json:"operation"`
	PaneID          *string `json:"pane_id"`
	PaneGeneration  *uint64 `json:"pane_generation"`
	PrincipalRef    *string `json:"principal_ref"`
	ClientSessionID *string `json:"client_session_id"`
	Origin          *string `json:"origin"`
	IssuedAt        *int64  `json:"issued_at"`
	ExpiresAt       *int64  `json:"expires_at"`
	Nonce           *string `json:"nonce"`
}

type strictCreateWireClaims struct {
	V               *int      `json:"v"`
	Operation       *string   `json:"operation"`
	SessionID       *string   `json:"session_id"`
	WorkspaceID     *string   `json:"workspace_id"`
	TargetPaneID    *string   `json:"target_pane_id"`
	Mode            *string   `json:"mode"`
	Cwd             *string   `json:"cwd"`
	Command         *[]string `json:"command"`
	PrincipalRef    *string   `json:"principal_ref"`
	ClientSessionID *string   `json:"client_session_id"`
	Origin          *string   `json:"origin"`
	IssuedAt        *int64    `json:"issued_at"`
	ExpiresAt       *int64    `json:"expires_at"`
	Nonce           *string   `json:"nonce"`
}

type strictSessionCreateWireClaims struct {
	V               *int    `json:"v"`
	Operation       *string `json:"operation"`
	SessionName     *string `json:"session_name"`
	PrincipalRef    *string `json:"principal_ref"`
	ClientSessionID *string `json:"client_session_id"`
	Origin          *string `json:"origin"`
	IssuedAt        *int64  `json:"issued_at"`
	ExpiresAt       *int64  `json:"expires_at"`
	Nonce           *string `json:"nonce"`
}

type strictSessionDeleteWireClaims struct {
	V               *int    `json:"v"`
	Operation       *string `json:"operation"`
	SessionID       *string `json:"session_id"`
	Mode            *string `json:"mode"`
	Force           *bool   `json:"force"`
	PrincipalRef    *string `json:"principal_ref"`
	ClientSessionID *string `json:"client_session_id"`
	Origin          *string `json:"origin"`
	IssuedAt        *int64  `json:"issued_at"`
	ExpiresAt       *int64  `json:"expires_at"`
	Nonce           *string `json:"nonce"`
}

// VerifyParams supplies request-context expectations against which a takeover stepup_token is verified.
type VerifyParams struct {
	Token                 string
	ExpectedPaneID        string
	LivePaneGeneration    uint64
	HeaderPrincipalRef    string
	HeaderOrigin          string
	RemoteTerminalEnabled bool
}

// VerifyCreateParams supplies the 6 execution-determining creation fields against which a pane.create stepup_token is verified.
type VerifyCreateParams struct {
	Token                 string
	ExpectedSessionID     string
	ExpectedWorkspaceID   string
	ExpectedTargetPaneID  string
	ExpectedMode          string
	ExpectedCwd           string
	ExpectedCommand       []string
	HeaderPrincipalRef    string
	HeaderOrigin          string
	RemoteTerminalEnabled bool
	DeferNonceConsume     bool
}

// VerifySessionCreateParams supplies request-context expectations against which a session.create stepup_token is verified.
type VerifySessionCreateParams struct {
	Token                 string
	ExpectedSessionName   string
	ResolvedSocketPath    string
	HeaderPrincipalRef    string
	HeaderOrigin          string
	RemoteTerminalEnabled bool
	DeferNonceConsume     bool
}

// VerifySessionDeleteParams supplies request-context expectations against which a session.delete stepup_token is verified.
type VerifySessionDeleteParams struct {
	Token                 string
	ExpectedSessionID     string
	ExpectedMode          string
	ExpectedForce         bool
	HeaderPrincipalRef    string
	HeaderOrigin          string
	RemoteTerminalEnabled bool
	DeferNonceConsume     bool
}

// Verifier validates v1.<payload_b64url>.<sig_b64url> HMAC-SHA256 tokens using a 32-byte stepup.key,
// injectable Clock, and an in-memory expiring nonce map for one-time pane.create token consumption.
type Verifier struct {
	key   [StepupKeySize]byte
	clock Clock

	mu             sync.Mutex
	consumedNonces map[string]int64
}

// NewVerifier constructs a constant-time HMAC-SHA256 step-up token verifier.
func NewVerifier(key []byte, clock Clock) (*Verifier, error) {
	if len(key) != StepupKeySize {
		return nil, fmt.Errorf("%w: stepup.key must be %d bytes", ErrInvalidStepupKey, StepupKeySize)
	}
	if clock == nil {
		clock = RealClock{}
	}
	var v Verifier
	copy(v.key[:], key)
	v.clock = clock
	v.consumedNonces = make(map[string]int64)
	return &v, nil
}

func (v *Verifier) verifyEnvelopeAndMAC(token string) ([]byte, error) {
	if token == "" {
		return nil, ErrStepupRequired
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != "v1" || parts[1] == "" || parts[2] == "" {
		return nil, ErrStepupRequired
	}
	if strings.ContainsRune(parts[1], '=') || strings.ContainsRune(parts[2], '=') {
		return nil, ErrStepupRequired
	}

	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, ErrStepupRequired
	}
	gotSig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(gotSig) != sha256.Size {
		return nil, ErrStepupRequired
	}

	mac := hmac.New(sha256.New, v.key[:])
	_, _ = mac.Write([]byte(stepupSigningPrefix))
	_, _ = mac.Write([]byte(parts[1]))
	expectedSig := mac.Sum(nil)
	if !hmac.Equal(gotSig, expectedSig) {
		return nil, ErrStepupRequired
	}
	return payloadJSON, nil
}

func (v *Verifier) verifyCommonClaims(
	version int,
	principalRef, clientSessionID, nonce, origin string,
	issuedAt, expiresAt int64,
	headerPrincipalRef, headerOrigin string,
	remoteEnabled bool,
) (int64, error) {
	if version != 1 {
		return 0, ErrStepupRequired
	}
	if !tokenPrincipalRe.MatchString(principalRef) {
		return 0, ErrStepupRequired
	}
	if headerPrincipalRef != "" && principalRef != headerPrincipalRef {
		return 0, ErrStepupRequired
	}
	if !tokenClientSessionRe.MatchString(clientSessionID) {
		return 0, ErrStepupRequired
	}
	if !tokenNonceRe.MatchString(nonce) {
		return 0, ErrStepupRequired
	}
	if origin != "local" && origin != "remote" {
		return 0, ErrStepupRequired
	}
	if headerOrigin != "" && origin != headerOrigin {
		return 0, ErrStepupRequired
	}
	if origin == "remote" && !remoteEnabled {
		return 0, ErrRemoteTerminalDisabled
	}

	nowUnix := v.clock.Now().Unix()
	if issuedAt <= 0 || issuedAt > math.MaxInt64-MaxClockSkewSeconds || issuedAt > nowUnix+MaxClockSkewSeconds {
		return 0, ErrStepupRequired
	}
	if expiresAt <= issuedAt || expiresAt-issuedAt > MaxStepupTTLSeconds {
		return 0, ErrStepupRequired
	}
	if nowUnix >= expiresAt {
		return 0, ErrStepupExpired
	}
	return nowUnix, nil
}

func decodeStrictTokenJSON(payloadJSON []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(payloadJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return ErrStepupRequired
	}
	return nil
}

func isCanonicalCoreSessionID(raw string) bool {
	if !strings.HasPrefix(raw, "core:") {
		return false
	}
	return SessionNameRe.MatchString(strings.TrimPrefix(raw, "core:"))
}

// Verify checks signature authenticity, closed JSON schema, operation ("pane.takeover" or omitted),
// principal/origin binding, 300s TTL + 5s skew bounds, and target (pane_id, pane_generation) binding.
func (v *Verifier) Verify(p VerifyParams) (StepupClaims, error) {
	payloadJSON, err := v.verifyEnvelopeAndMAC(p.Token)
	if err != nil {
		return StepupClaims{}, err
	}

	var wire strictWireClaims
	if err := decodeStrictTokenJSON(payloadJSON, &wire); err != nil {
		return StepupClaims{}, ErrStepupRequired
	}
	if wire.V == nil || wire.PaneID == nil || wire.PaneGeneration == nil ||
		wire.PrincipalRef == nil || wire.ClientSessionID == nil ||
		wire.Origin == nil || wire.IssuedAt == nil || wire.ExpiresAt == nil || wire.Nonce == nil {
		return StepupClaims{}, ErrStepupRequired
	}

	op := OperationPaneTakeover
	if wire.Operation != nil && *wire.Operation != "" {
		if *wire.Operation != OperationPaneTakeover {
			return StepupClaims{}, ErrStepupRequired
		}
		op = *wire.Operation
	}

	claims := StepupClaims{
		V:               *wire.V,
		Operation:       op,
		PaneID:          *wire.PaneID,
		PaneGeneration:  *wire.PaneGeneration,
		PrincipalRef:    *wire.PrincipalRef,
		ClientSessionID: *wire.ClientSessionID,
		Origin:          *wire.Origin,
		IssuedAt:        *wire.IssuedAt,
		ExpiresAt:       *wire.ExpiresAt,
		Nonce:           *wire.Nonce,
	}

	// Target pane_id binding precedes generation/expiry checks so cross-pane token replay fails closed with STEPUP_REQUIRED.
	if claims.PaneID == "" || claims.PaneID != p.ExpectedPaneID {
		return StepupClaims{}, ErrStepupRequired
	}

	if _, err := v.verifyCommonClaims(
		claims.V,
		claims.PrincipalRef,
		claims.ClientSessionID,
		claims.Nonce,
		claims.Origin,
		claims.IssuedAt,
		claims.ExpiresAt,
		p.HeaderPrincipalRef,
		p.HeaderOrigin,
		p.RemoteTerminalEnabled,
	); err != nil {
		return StepupClaims{}, err
	}

	if claims.PaneGeneration == 0 || claims.PaneGeneration != p.LivePaneGeneration {
		return StepupClaims{}, ErrPaneGenerationMismatch
	}
	return claims, nil
}

// VerifyCreate checks signature authenticity, closed JSON schema, operation == "pane.create",
// exact 1:1 6-field execution binding (session_id, workspace_id, target_pane_id, mode, cwd, command),
// <= 300s TTL + <= 5s skew bounds, and one-time in-memory nonce replay protection.
func (v *Verifier) VerifyCreate(p VerifyCreateParams) (CreateStepupClaims, error) {
	payloadJSON, err := v.verifyEnvelopeAndMAC(p.Token)
	if err != nil {
		return CreateStepupClaims{}, err
	}

	var wire strictCreateWireClaims
	if err := decodeStrictTokenJSON(payloadJSON, &wire); err != nil {
		return CreateStepupClaims{}, ErrStepupRequired
	}
	if wire.V == nil || wire.Operation == nil ||
		wire.SessionID == nil || wire.WorkspaceID == nil || wire.TargetPaneID == nil ||
		wire.Mode == nil || wire.Cwd == nil || wire.Command == nil || *wire.Command == nil ||
		wire.PrincipalRef == nil || wire.ClientSessionID == nil ||
		wire.Origin == nil || wire.IssuedAt == nil || wire.ExpiresAt == nil || wire.Nonce == nil {
		return CreateStepupClaims{}, ErrStepupRequired
	}
	if *wire.Operation != OperationPaneCreate {
		return CreateStepupClaims{}, ErrStepupRequired
	}

	claims := CreateStepupClaims{
		V:               *wire.V,
		Operation:       *wire.Operation,
		SessionID:       *wire.SessionID,
		WorkspaceID:     *wire.WorkspaceID,
		TargetPaneID:    *wire.TargetPaneID,
		Mode:            *wire.Mode,
		Cwd:             *wire.Cwd,
		Command:         append([]string{}, (*wire.Command)...),
		PrincipalRef:    *wire.PrincipalRef,
		ClientSessionID: *wire.ClientSessionID,
		Origin:          *wire.Origin,
		IssuedAt:        *wire.IssuedAt,
		ExpiresAt:       *wire.ExpiresAt,
		Nonce:           *wire.Nonce,
	}

	expectedCmd := p.ExpectedCommand
	if expectedCmd == nil {
		expectedCmd = []string{}
	}
	if claims.SessionID == "" || claims.SessionID != p.ExpectedSessionID ||
		claims.WorkspaceID != p.ExpectedWorkspaceID ||
		claims.TargetPaneID != p.ExpectedTargetPaneID ||
		claims.Mode == "" || claims.Mode != p.ExpectedMode ||
		claims.Cwd != p.ExpectedCwd ||
		!slices.Equal(claims.Command, expectedCmd) {
		return CreateStepupClaims{}, ErrStepupRequired
	}

	nowUnix, err := v.verifyCommonClaims(
		claims.V,
		claims.PrincipalRef,
		claims.ClientSessionID,
		claims.Nonce,
		claims.Origin,
		claims.IssuedAt,
		claims.ExpiresAt,
		p.HeaderPrincipalRef,
		p.HeaderOrigin,
		p.RemoteTerminalEnabled,
	)
	if err != nil {
		return CreateStepupClaims{}, err
	}

	if p.DeferNonceConsume {
		if v.isNonceConsumed(claims.Nonce, nowUnix) {
			return CreateStepupClaims{}, ErrStepupRequired
		}
		return claims, nil
	}
	if err := v.ConsumeNonce(claims.Nonce, claims.ExpiresAt); err != nil {
		return CreateStepupClaims{}, err
	}
	return claims, nil
}

// VerifySessionCreate checks session_name grammar, optional <= 103-byte socket path budget,
// signature authenticity, closed JSON schema, operation == "session.create", exact 1:1 session_name binding,
// <= 300s TTL + <= 5s skew bounds, and one-time in-memory nonce replay protection.
func (v *Verifier) VerifySessionCreate(p VerifySessionCreateParams) (SessionCreateStepupClaims, error) {
	if !SessionNameRe.MatchString(p.ExpectedSessionName) {
		return SessionCreateStepupClaims{}, ErrStepupRequired
	}
	if p.ResolvedSocketPath != "" {
		if err := config.ValidateSocketPathBudget(p.ResolvedSocketPath); err != nil {
			return SessionCreateStepupClaims{}, err
		}
	}

	payloadJSON, err := v.verifyEnvelopeAndMAC(p.Token)
	if err != nil {
		return SessionCreateStepupClaims{}, err
	}

	var wire strictSessionCreateWireClaims
	if err := decodeStrictTokenJSON(payloadJSON, &wire); err != nil {
		return SessionCreateStepupClaims{}, ErrStepupRequired
	}
	if wire.V == nil || wire.Operation == nil || wire.SessionName == nil ||
		wire.PrincipalRef == nil || wire.ClientSessionID == nil ||
		wire.Origin == nil || wire.IssuedAt == nil || wire.ExpiresAt == nil || wire.Nonce == nil {
		return SessionCreateStepupClaims{}, ErrStepupRequired
	}
	if *wire.Operation != OperationSessionCreate {
		return SessionCreateStepupClaims{}, ErrStepupRequired
	}

	claims := SessionCreateStepupClaims{
		V:               *wire.V,
		Operation:       *wire.Operation,
		SessionName:     *wire.SessionName,
		PrincipalRef:    *wire.PrincipalRef,
		ClientSessionID: *wire.ClientSessionID,
		Origin:          *wire.Origin,
		IssuedAt:        *wire.IssuedAt,
		ExpiresAt:       *wire.ExpiresAt,
		Nonce:           *wire.Nonce,
	}

	if claims.SessionName != p.ExpectedSessionName {
		return SessionCreateStepupClaims{}, ErrStepupRequired
	}

	nowUnix, err := v.verifyCommonClaims(
		claims.V,
		claims.PrincipalRef,
		claims.ClientSessionID,
		claims.Nonce,
		claims.Origin,
		claims.IssuedAt,
		claims.ExpiresAt,
		p.HeaderPrincipalRef,
		p.HeaderOrigin,
		p.RemoteTerminalEnabled,
	)
	if err != nil {
		return SessionCreateStepupClaims{}, err
	}

	if p.DeferNonceConsume {
		if v.isNonceConsumed(claims.Nonce, nowUnix) {
			return SessionCreateStepupClaims{}, ErrStepupRequired
		}
		return claims, nil
	}
	if err := v.ConsumeNonce(claims.Nonce, claims.ExpiresAt); err != nil {
		return SessionCreateStepupClaims{}, err
	}
	return claims, nil
}

// VerifySessionDelete unconditionally rejects the protected default herdr-core session before any token or nonce check,
// then verifies signature authenticity, closed JSON schema, operation == "session.delete", valid mode ("park"|"purge"),
// exact 1:1 (session_id, mode, force) binding, <= 300s TTL + <= 5s skew bounds, and one-time in-memory nonce consumption.
func (v *Verifier) VerifySessionDelete(p VerifySessionDeleteParams) (SessionDeleteStepupClaims, error) {
	if IsDefaultSessionIdentifier(p.ExpectedSessionID) {
		return SessionDeleteStepupClaims{}, ErrDefaultSessionProtected
	}
	if !isCanonicalCoreSessionID(p.ExpectedSessionID) {
		return SessionDeleteStepupClaims{}, ErrStepupRequired
	}

	payloadJSON, err := v.verifyEnvelopeAndMAC(p.Token)
	if err != nil {
		return SessionDeleteStepupClaims{}, err
	}

	var wire strictSessionDeleteWireClaims
	if err := decodeStrictTokenJSON(payloadJSON, &wire); err != nil {
		return SessionDeleteStepupClaims{}, ErrStepupRequired
	}
	if wire.V == nil || wire.Operation == nil ||
		wire.SessionID == nil || wire.Mode == nil || wire.Force == nil ||
		wire.PrincipalRef == nil || wire.ClientSessionID == nil ||
		wire.Origin == nil || wire.IssuedAt == nil || wire.ExpiresAt == nil || wire.Nonce == nil {
		return SessionDeleteStepupClaims{}, ErrStepupRequired
	}
	if IsDefaultSessionIdentifier(*wire.SessionID) {
		return SessionDeleteStepupClaims{}, ErrDefaultSessionProtected
	}
	if !isCanonicalCoreSessionID(*wire.SessionID) {
		return SessionDeleteStepupClaims{}, ErrStepupRequired
	}
	if *wire.Operation != OperationSessionDelete {
		return SessionDeleteStepupClaims{}, ErrStepupRequired
	}

	claims := SessionDeleteStepupClaims{
		V:               *wire.V,
		Operation:       *wire.Operation,
		SessionID:       *wire.SessionID,
		Mode:            *wire.Mode,
		Force:           *wire.Force,
		PrincipalRef:    *wire.PrincipalRef,
		ClientSessionID: *wire.ClientSessionID,
		Origin:          *wire.Origin,
		IssuedAt:        *wire.IssuedAt,
		ExpiresAt:       *wire.ExpiresAt,
		Nonce:           *wire.Nonce,
	}

	if claims.Mode != "park" && claims.Mode != "purge" {
		return SessionDeleteStepupClaims{}, ErrStepupRequired
	}
	if claims.SessionID == "" || claims.SessionID != p.ExpectedSessionID ||
		claims.Mode != p.ExpectedMode ||
		claims.Force != p.ExpectedForce {
		return SessionDeleteStepupClaims{}, ErrStepupRequired
	}

	nowUnix, err := v.verifyCommonClaims(
		claims.V,
		claims.PrincipalRef,
		claims.ClientSessionID,
		claims.Nonce,
		claims.Origin,
		claims.IssuedAt,
		claims.ExpiresAt,
		p.HeaderPrincipalRef,
		p.HeaderOrigin,
		p.RemoteTerminalEnabled,
	)
	if err != nil {
		return SessionDeleteStepupClaims{}, err
	}

	if p.DeferNonceConsume {
		if v.isNonceConsumed(claims.Nonce, nowUnix) {
			return SessionDeleteStepupClaims{}, ErrStepupRequired
		}
		return claims, nil
	}
	if err := v.ConsumeNonce(claims.Nonce, claims.ExpiresAt); err != nil {
		return SessionDeleteStepupClaims{}, err
	}
	return claims, nil
}

func (v *Verifier) isNonceConsumed(nonce string, nowUnix int64) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	for k, exp := range v.consumedNonces {
		if exp <= nowUnix {
			delete(v.consumedNonces, k)
		}
	}
	_, exists := v.consumedNonces[nonce]
	return exists
}

// ConsumeNonce atomically records nonce in memory until expiresAt (lazily pruning expired entries with zero disk persistence).
func (v *Verifier) ConsumeNonce(nonce string, expiresAt int64) error {
	nowUnix := v.clock.Now().Unix()
	if nowUnix >= expiresAt {
		return ErrStepupExpired
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	for k, exp := range v.consumedNonces {
		if exp <= nowUnix {
			delete(v.consumedNonces, k)
		}
	}
	if _, exists := v.consumedNonces[nonce]; exists {
		return ErrStepupRequired
	}
	v.consumedNonces[nonce] = expiresAt
	return nil
}

// SignToken mints an airlock.stepup/v1 takeover token using a 32-byte stepup.key.
func SignToken(key []byte, claims StepupClaims) (string, error) {
	return signPayloadJSON(key, claims)
}

// SignCreateToken mints an airlock.stepup/v1 pane.create token using a 32-byte stepup.key.
func SignCreateToken(key []byte, claims CreateStepupClaims) (string, error) {
	if claims.Command == nil {
		claims.Command = []string{}
	}
	return signPayloadJSON(key, claims)
}

// SignSessionCreateToken mints an airlock.stepup/v1 session.create token using a 32-byte stepup.key.
func SignSessionCreateToken(key []byte, claims SessionCreateStepupClaims) (string, error) {
	return signPayloadJSON(key, claims)
}

// SignSessionDeleteToken mints an airlock.stepup/v1 session.delete token using a 32-byte stepup.key.
func SignSessionDeleteToken(key []byte, claims SessionDeleteStepupClaims) (string, error) {
	return signPayloadJSON(key, claims)
}

func signPayloadJSON(key []byte, claims any) (string, error) {
	if len(key) != StepupKeySize {
		return "", ErrInvalidStepupKey
	}
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(stepupSigningPrefix))
	_, _ = mac.Write([]byte(payloadB64))
	sigB64 := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return "v1." + payloadB64 + "." + sigB64, nil
}
