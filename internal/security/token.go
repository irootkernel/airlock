package security

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

const (
	// MaxStepupTTLSeconds is the hard 5-minute (300s) Gul D47 step-up token lifetime ceiling.
	MaxStepupTTLSeconds int64 = 300
	// MaxClockSkewSeconds is the maximum tolerated future issued_at clock skew.
	MaxClockSkewSeconds int64 = 5
	stepupSigningPrefix       = "airlock.stepup/v1."
)

var (
	// ErrStepupRequired indicates a missing, malformed, bad-signature, skewed, or mismatched stepup_token (403 STEPUP_REQUIRED).
	ErrStepupRequired = errors.New("valid step-up HMAC token required")
	// ErrStepupExpired indicates an otherwise valid stepup_token or takeover lease has reached expires_at (403 STEPUP_EXPIRED).
	ErrStepupExpired = errors.New("step-up token or takeover lease expired")
	// ErrRemoteTerminalDisabled indicates a remote origin token/request while remote_terminal_enabled is false (403 REMOTE_TERMINAL_DISABLED).
	ErrRemoteTerminalDisabled = errors.New("remote terminal takeover is disabled")
	// ErrPaneGenerationMismatch indicates pane_generation does not match the live herdr pane (409 PANE_GENERATION_MISMATCH).
	ErrPaneGenerationMismatch = errors.New("pane_generation mismatch")
	// ErrTakeoverLocked indicates another client session holds an active single-writer takeover lease (409 TAKEOVER_LOCKED).
	ErrTakeoverLocked = errors.New("pane takeover locked by another active session")

	tokenPrincipalRe     = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}:[A-Za-z0-9_-]{16,128}$`)
	tokenClientSessionRe = regexp.MustCompile(`^[A-Za-z0-9_-]{8,128}$`)
	tokenNonceRe         = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)
)

// StepupClaims represents the verified payload of an airlock.stepup/v1 HMAC token.
type StepupClaims struct {
	V               int    `json:"v"`
	PaneID          string `json:"pane_id"`
	PaneGeneration  uint64 `json:"pane_generation"`
	PrincipalRef    string `json:"principal_ref"`
	ClientSessionID string `json:"client_session_id"`
	Origin          string `json:"origin"`
	IssuedAt        int64  `json:"issued_at"`
	ExpiresAt       int64  `json:"expires_at"`
	Nonce           string `json:"nonce"`
}

type strictWireClaims struct {
	V               *int    `json:"v"`
	PaneID          *string `json:"pane_id"`
	PaneGeneration  *uint64 `json:"pane_generation"`
	PrincipalRef    *string `json:"principal_ref"`
	ClientSessionID *string `json:"client_session_id"`
	Origin          *string `json:"origin"`
	IssuedAt        *int64  `json:"issued_at"`
	ExpiresAt       *int64  `json:"expires_at"`
	Nonce           *string `json:"nonce"`
}

// VerifyParams supplies request-context expectations against which a stepup_token is verified.
type VerifyParams struct {
	Token                 string
	ExpectedPaneID        string
	LivePaneGeneration    uint64
	HeaderPrincipalRef    string
	HeaderOrigin          string
	RemoteTerminalEnabled bool
}

// Verifier validates v1.<payload_b64url>.<sig_b64url> HMAC-SHA256 tokens using a 32-byte stepup.key and injectable Clock.
type Verifier struct {
	key   [StepupKeySize]byte
	clock Clock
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
	return &v, nil
}

// Verify checks signature authenticity, closed JSON schema, principal/origin binding, 300s TTL + 5s skew bounds,
// and target (pane_id, pane_generation) binding. Never echoes secret key or raw token bytes in errors.
func (v *Verifier) Verify(p VerifyParams) (StepupClaims, error) {
	if p.Token == "" {
		return StepupClaims{}, ErrStepupRequired
	}
	parts := strings.Split(p.Token, ".")
	if len(parts) != 3 || parts[0] != "v1" || parts[1] == "" || parts[2] == "" {
		return StepupClaims{}, ErrStepupRequired
	}
	if strings.ContainsRune(parts[1], '=') || strings.ContainsRune(parts[2], '=') {
		return StepupClaims{}, ErrStepupRequired
	}

	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return StepupClaims{}, ErrStepupRequired
	}
	gotSig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(gotSig) != sha256.Size {
		return StepupClaims{}, ErrStepupRequired
	}

	mac := hmac.New(sha256.New, v.key[:])
	_, _ = mac.Write([]byte(stepupSigningPrefix))
	_, _ = mac.Write([]byte(parts[1]))
	expectedSig := mac.Sum(nil)
	if !hmac.Equal(gotSig, expectedSig) {
		return StepupClaims{}, ErrStepupRequired
	}

	dec := json.NewDecoder(bytes.NewReader(payloadJSON))
	dec.DisallowUnknownFields()
	var wire strictWireClaims
	if err := dec.Decode(&wire); err != nil {
		return StepupClaims{}, ErrStepupRequired
	}
	if dec.More() {
		return StepupClaims{}, ErrStepupRequired
	}
	if wire.V == nil || wire.PaneID == nil || wire.PaneGeneration == nil ||
		wire.PrincipalRef == nil || wire.ClientSessionID == nil ||
		wire.Origin == nil || wire.IssuedAt == nil || wire.ExpiresAt == nil || wire.Nonce == nil {
		return StepupClaims{}, ErrStepupRequired
	}

	claims := StepupClaims{
		V:               *wire.V,
		PaneID:          *wire.PaneID,
		PaneGeneration:  *wire.PaneGeneration,
		PrincipalRef:    *wire.PrincipalRef,
		ClientSessionID: *wire.ClientSessionID,
		Origin:          *wire.Origin,
		IssuedAt:        *wire.IssuedAt,
		ExpiresAt:       *wire.ExpiresAt,
		Nonce:           *wire.Nonce,
	}

	if claims.V != 1 {
		return StepupClaims{}, ErrStepupRequired
	}
	if !tokenPrincipalRe.MatchString(claims.PrincipalRef) {
		return StepupClaims{}, ErrStepupRequired
	}
	if p.HeaderPrincipalRef != "" && claims.PrincipalRef != p.HeaderPrincipalRef {
		return StepupClaims{}, ErrStepupRequired
	}
	if !tokenClientSessionRe.MatchString(claims.ClientSessionID) {
		return StepupClaims{}, ErrStepupRequired
	}
	if !tokenNonceRe.MatchString(claims.Nonce) {
		return StepupClaims{}, ErrStepupRequired
	}
	if claims.Origin != "local" && claims.Origin != "remote" {
		return StepupClaims{}, ErrStepupRequired
	}
	if p.HeaderOrigin != "" && claims.Origin != p.HeaderOrigin {
		return StepupClaims{}, ErrStepupRequired
	}
	if claims.Origin == "remote" && !p.RemoteTerminalEnabled {
		return StepupClaims{}, ErrRemoteTerminalDisabled
	}

	// Target pane_id binding precedes generation/expiry checks so cross-pane token replay always fails closed with STEPUP_REQUIRED.
	if claims.PaneID == "" || claims.PaneID != p.ExpectedPaneID {
		return StepupClaims{}, ErrStepupRequired
	}

	nowUnix := v.clock.Now().Unix()
	if claims.IssuedAt > nowUnix+MaxClockSkewSeconds {
		return StepupClaims{}, ErrStepupRequired
	}
	if claims.ExpiresAt <= claims.IssuedAt || (claims.ExpiresAt-claims.IssuedAt) > MaxStepupTTLSeconds {
		return StepupClaims{}, ErrStepupRequired
	}
	if nowUnix >= claims.ExpiresAt {
		return StepupClaims{}, ErrStepupExpired
	}

	if claims.PaneGeneration == 0 || claims.PaneGeneration != p.LivePaneGeneration {
		return StepupClaims{}, ErrPaneGenerationMismatch
	}

	return claims, nil
}

// SignToken mints an airlock.stepup/v1 token using a 32-byte stepup.key (used by local same-UID Gul callers and test suites).
func SignToken(key []byte, claims StepupClaims) (string, error) {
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
