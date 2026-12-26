package security_test

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"airlock/internal/config"
	"airlock/internal/security"
)

func TestSecurityGinkgoSuite(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "Internal Step-Up HMAC & Takeover Security Suite")
}

var _ = Describe("stepup.key HMAC verification, single-writer lease arbitration, pane.create binding, and expiry revocation", func() {
	var (
		key   []byte
		clock *security.ManualClock
		t0    time.Time
	)

	BeforeEach(func() {
		key = bytes.Repeat([]byte{0x42}, security.StepupKeySize)
		t0 = time.Unix(1798000000, 0).UTC()
		clock = security.NewManualClock(t0)
	})

	validClaims := func() security.StepupClaims {
		return security.StepupClaims{
			V:               1,
			PaneID:          "core:default:t3",
			PaneGeneration:  77,
			PrincipalRef:    "gul-session:7f3c0d1e9a2b4c5d",
			ClientSessionID: "cs_0193df987c204a91",
			Origin:          "local",
			IssuedAt:        t0.Unix(),
			ExpiresAt:       t0.Unix() + 300,
			Nonce:           "8f4e2b1c9a0d7e6f5c4b3a2918273645",
		}
	}

	validCreateClaims := func() security.CreateStepupClaims {
		return security.CreateStepupClaims{
			V:               1,
			Operation:       security.OperationPaneCreate,
			SessionID:       "tui:rk-aquarium",
			WorkspaceID:     "tui:rk-aquarium:w1",
			TargetPaneID:    "tui:rk-aquarium:w1:p1",
			Mode:            "split-right",
			Cwd:             "",
			Command:         []string{"zsh", "-l"},
			PrincipalRef:    "gul-session:7f3c0d1e9a2b4c5d",
			ClientSessionID: "cs_0193df987c204a91",
			Origin:          "local",
			IssuedAt:        t0.Unix(),
			ExpiresAt:       t0.Unix() + 300,
			Nonce:           "create_nonce_0123456789abcdef01",
		}
	}

	validSessionCreateClaims := func(name string) security.SessionCreateStepupClaims {
		return security.SessionCreateStepupClaims{
			V:               1,
			Operation:       security.OperationSessionCreate,
			SessionName:     name,
			PrincipalRef:    "gul-session:7f3c0d1e9a2b4c5d",
			ClientSessionID: "cs_0193df987c204a91",
			Origin:          "local",
			IssuedAt:        t0.Unix(),
			ExpiresAt:       t0.Unix() + 300,
			Nonce:           "sess_create_nonce_0123456789ab",
		}
	}

	validSessionDeleteClaims := func(sessionID, mode string, force bool) security.SessionDeleteStepupClaims {
		return security.SessionDeleteStepupClaims{
			V:               1,
			Operation:       security.OperationSessionDelete,
			SessionID:       sessionID,
			Mode:            mode,
			Force:           force,
			PrincipalRef:    "gul-session:7f3c0d1e9a2b4c5d",
			ClientSessionID: "cs_0193df987c204a91",
			Origin:          "local",
			IssuedAt:        t0.Unix(),
			ExpiresAt:       t0.Unix() + 300,
			Nonce:           "sess_delete_nonce_0123456789ab",
		}
	}

	It("verifies valid v1.<payload>.<sig> tokens and rejects bad signatures, unknown JSON fields, skew > 5s, TTL > 300s, remote origin, pane mismatch, and generation mismatch", func() {
		verifier, err := security.NewVerifier(key, clock)
		Expect(err).NotTo(HaveOccurred())

		tok, err := security.SignToken(key, validClaims())
		Expect(err).NotTo(HaveOccurred())

		got, err := verifier.Verify(security.VerifyParams{
			Token:                 tok,
			ExpectedPaneID:        "core:default:t3",
			LivePaneGeneration:    77,
			HeaderPrincipalRef:    "gul-session:7f3c0d1e9a2b4c5d",
			HeaderOrigin:          "local",
			RemoteTerminalEnabled: false,
		})
		Expect(err).NotTo(HaveOccurred())
		Expect(got.ClientSessionID).To(Equal("cs_0193df987c204a91"))

		// Bad signature
		wrongKey := bytes.Repeat([]byte{0x99}, security.StepupKeySize)
		badSigTok, _ := security.SignToken(wrongKey, validClaims())
		_, err = verifier.Verify(security.VerifyParams{
			Token:              badSigTok,
			ExpectedPaneID:     "core:default:t3",
			LivePaneGeneration: 77,
		})
		Expect(err).To(MatchError(security.ErrStepupRequired))

		// Unknown extra property in payload JSON must be rejected (additionalProperties: false).
		extraJSON := `{"v":1,"pane_id":"core:default:t3","pane_generation":77,"principal_ref":"gul-session:7f3c0d1e9a2b4c5d","client_session_id":"cs_0193df987c204a91","origin":"local","issued_at":1798000000,"expires_at":1798000300,"nonce":"8f4e2b1c9a0d7e6f5c4b3a2918273645","extra":true}`
		extraB64 := base64.RawURLEncoding.EncodeToString([]byte(extraJSON))
		_, err = verifier.Verify(security.VerifyParams{
			Token:              "v1." + extraB64 + ".AAAA",
			ExpectedPaneID:     "core:default:t3",
			LivePaneGeneration: 77,
		})
		Expect(err).To(MatchError(security.ErrStepupRequired))

		// Future skew > 5s rejected with STEPUP_REQUIRED.
		skewed := validClaims()
		skewed.IssuedAt = t0.Unix() + 6
		skewed.ExpiresAt = skewed.IssuedAt + 60
		skewTok, _ := security.SignToken(key, skewed)
		_, err = verifier.Verify(security.VerifyParams{Token: skewTok, ExpectedPaneID: "core:default:t3", LivePaneGeneration: 77})
		Expect(err).To(MatchError(security.ErrStepupRequired))

		// TTL > 300s rejected with STEPUP_REQUIRED.
		longTTL := validClaims()
		longTTL.ExpiresAt = t0.Unix() + 301
		longTok, _ := security.SignToken(key, longTTL)
		_, err = verifier.Verify(security.VerifyParams{Token: longTok, ExpectedPaneID: "core:default:t3", LivePaneGeneration: 77})
		Expect(err).To(MatchError(security.ErrStepupRequired))

		// Remote origin rejected with REMOTE_TERMINAL_DISABLED when remote_terminal_enabled == false.
		remoteClaims := validClaims()
		remoteClaims.Origin = "remote"
		remoteTok, _ := security.SignToken(key, remoteClaims)
		_, err = verifier.Verify(security.VerifyParams{
			Token:                 remoteTok,
			ExpectedPaneID:        "core:default:t3",
			LivePaneGeneration:    77,
			RemoteTerminalEnabled: false,
		})
		Expect(err).To(MatchError(security.ErrRemoteTerminalDisabled))

		// Wrong pane_id rejected with STEPUP_REQUIRED.
		_, err = verifier.Verify(security.VerifyParams{Token: tok, ExpectedPaneID: "core:default:t9", LivePaneGeneration: 77})
		Expect(err).To(MatchError(security.ErrStepupRequired))

		// Stale pane_generation rejected with PANE_GENERATION_MISMATCH.
		_, err = verifier.Verify(security.VerifyParams{Token: tok, ExpectedPaneID: "core:default:t3", LivePaneGeneration: 88})
		Expect(err).To(MatchError(security.ErrPaneGenerationMismatch))
	})

	It("enforces 1:1 6-field VerifyCreate binding, blocks cross-operation token replay, consumes nonces once in memory until expiry, and redacts pane_created audit entries", func() {
		verifier, err := security.NewVerifier(key, clock)
		Expect(err).NotTo(HaveOccurred())

		createTok, err := security.SignCreateToken(key, validCreateClaims())
		Expect(err).NotTo(HaveOccurred())
		takeoverTok, err := security.SignToken(key, validClaims())
		Expect(err).NotTo(HaveOccurred())

		// Cross-operation replay: pane.create token rejected on Verify, and takeover token rejected on VerifyCreate.
		_, err = verifier.Verify(security.VerifyParams{
			Token:              createTok,
			ExpectedPaneID:     "tui:rk-aquarium:w1:p1",
			LivePaneGeneration: 1,
		})
		Expect(err).To(MatchError(security.ErrStepupRequired))

		baseParams := security.VerifyCreateParams{
			Token:                createTok,
			ExpectedSessionID:    "tui:rk-aquarium",
			ExpectedWorkspaceID:  "tui:rk-aquarium:w1",
			ExpectedTargetPaneID: "tui:rk-aquarium:w1:p1",
			ExpectedMode:         "split-right",
			ExpectedCwd:          "",
			ExpectedCommand:      []string{"zsh", "-l"},
		}
		badOp := baseParams
		badOp.Token = takeoverTok
		_, err = verifier.VerifyCreate(badOp)
		Expect(err).To(MatchError(security.ErrStepupRequired))

		// Any altered field among the 6 execution-determining fields fails closed with STEPUP_REQUIRED (without consuming nonce).
		wrongSession := baseParams
		wrongSession.ExpectedSessionID = "tui:rk-product"
		_, err = verifier.VerifyCreate(wrongSession)
		Expect(err).To(MatchError(security.ErrStepupRequired))

		wrongWorkspace := baseParams
		wrongWorkspace.ExpectedWorkspaceID = "tui:rk-aquarium:w2"
		_, err = verifier.VerifyCreate(wrongWorkspace)
		Expect(err).To(MatchError(security.ErrStepupRequired))

		wrongTarget := baseParams
		wrongTarget.ExpectedTargetPaneID = "tui:rk-aquarium:w1:p2"
		_, err = verifier.VerifyCreate(wrongTarget)
		Expect(err).To(MatchError(security.ErrStepupRequired))

		wrongMode := baseParams
		wrongMode.ExpectedMode = "new-tab"
		_, err = verifier.VerifyCreate(wrongMode)
		Expect(err).To(MatchError(security.ErrStepupRequired))

		wrongCwd := baseParams
		wrongCwd.ExpectedCwd = "/tmp"
		_, err = verifier.VerifyCreate(wrongCwd)
		Expect(err).To(MatchError(security.ErrStepupRequired))

		wrongCmd := baseParams
		wrongCmd.ExpectedCommand = []string{"zsh", "-c", "evil"}
		_, err = verifier.VerifyCreate(wrongCmd)
		Expect(err).To(MatchError(security.ErrStepupRequired))

		// Exact 6-field match succeeds once, and immediate replay with the same nonce is rejected with STEPUP_REQUIRED!
		gotCreate, err := verifier.VerifyCreate(baseParams)
		Expect(err).NotTo(HaveOccurred())
		Expect(gotCreate.Operation).To(Equal(security.OperationPaneCreate))

		_, err = verifier.VerifyCreate(baseParams)
		Expect(err).To(MatchError(security.ErrStepupRequired))

		// Redacted pane_created audit entry contains zero command arguments or token secrets.
		tmpDir := GinkgoT().TempDir()
		auditPath := filepath.Join(tmpDir, "logs", "takeover-audit.jsonl")
		audit := security.NewFileAuditLogger(auditPath)
		mgr := security.NewLeaseManager(verifier, clock, audit, nil)
		defer func() { _ = mgr.Close() }()

		Expect(mgr.RecordPaneCreated("tui:rk-aquarium:w1:p2", 99, "tui:rk-aquarium", gotCreate.PrincipalRef, gotCreate.Origin)).To(Succeed())
		rawAudit, err := os.ReadFile(auditPath)
		Expect(err).NotTo(HaveOccurred())
		auditStr := string(rawAudit)
		Expect(auditStr).To(ContainSubstring(`"event":"pane_created"`))
		Expect(auditStr).To(ContainSubstring(`"session_id":"tui:rk-aquarium"`))
		Expect(auditStr).NotTo(ContainSubstring("zsh"))
		Expect(auditStr).NotTo(ContainSubstring(createTok))
	})

	It("enforces single-writer exclusivity, preemption with newer issued_at, deterministic 300s expiry revocation without time.Sleep, and redacted audit logs", func() {
		verifier, err := security.NewVerifier(key, clock)
		Expect(err).NotTo(HaveOccurred())

		tmpDir := GinkgoT().TempDir()
		auditPath := filepath.Join(tmpDir, "logs", "takeover-audit.jsonl")
		audit := security.NewFileAuditLogger(auditPath)

		var statusUpdates []security.TakeoverSnapshot
		mgr := security.NewLeaseManager(verifier, clock, audit, func(_ string, _ uint64, snap security.TakeoverSnapshot) {
			statusUpdates = append(statusUpdates, snap)
		})
		defer func() { _ = mgr.Close() }()

		tokA, _ := security.SignToken(key, validClaims())
		leaseA, err := mgr.Acquire(security.AcquireParams{
			PaneID:              "core:default:t3",
			RequestedGeneration: 77,
			LiveGeneration:      77,
			StepupToken:         tokA,
		})
		Expect(err).NotTo(HaveOccurred())
		Expect(leaseA.LeaseID).To(HavePrefix("lease_"))
		Expect(statusUpdates).To(HaveLen(1))
		Expect(statusUpdates[0].Locked).To(BeTrue())

		claimsB := validClaims()
		claimsB.ClientSessionID = "cs_second_client_99"
		tokBSameTime, _ := security.SignToken(key, claimsB)
		_, err = mgr.Acquire(security.AcquireParams{
			PaneID:              "core:default:t3",
			RequestedGeneration: 77,
			LiveGeneration:      77,
			StepupToken:         tokBSameTime,
			ForcePreempt:        false,
		})
		Expect(err).To(MatchError(security.ErrTakeoverLocked))

		_, err = mgr.Acquire(security.AcquireParams{
			PaneID:              "core:default:t3",
			RequestedGeneration: 77,
			LiveGeneration:      77,
			StepupToken:         tokBSameTime,
			ForcePreempt:        true,
		})
		Expect(err).To(MatchError(security.ErrTakeoverLocked))

		clock.Advance(10 * time.Second)
		claimsBNewer := claimsB
		claimsBNewer.IssuedAt = clock.Now().Unix()
		claimsBNewer.ExpiresAt = claimsBNewer.IssuedAt + 300
		tokBNewer, _ := security.SignToken(key, claimsBNewer)

		leaseB, err := mgr.Acquire(security.AcquireParams{
			PaneID:              "core:default:t3",
			RequestedGeneration: 77,
			LiveGeneration:      77,
			StepupToken:         tokBNewer,
			ForcePreempt:        true,
		})
		Expect(err).NotTo(HaveOccurred())
		Expect(leaseB.LeaseID).NotTo(Equal(leaseA.LeaseID))

		_, err = mgr.VerifyActiveMutation(security.MutationAuthParams{
			PaneID:              "core:default:t3",
			LeaseID:             leaseA.LeaseID,
			RequestedGeneration: 77,
			LiveGeneration:      77,
			StepupToken:         tokA,
		})
		Expect(err).To(MatchError(security.ErrStepupRequired))

		verifiedLease, err := mgr.VerifyActiveMutation(security.MutationAuthParams{
			PaneID:              "core:default:t3",
			LeaseID:             leaseB.LeaseID,
			RequestedGeneration: 77,
			LiveGeneration:      77,
			StepupToken:         tokBNewer,
		})
		Expect(err).NotTo(HaveOccurred())
		Expect(mgr.RecordInputRelayed(verifiedLease, 19)).To(Succeed())

		clock.Advance(300 * time.Second)
		Expect(mgr.Lookup("core:default:t3", 77).Locked).To(BeFalse())
		Expect(statusUpdates[len(statusUpdates)-1].Locked).To(BeFalse())

		_, err = mgr.VerifyActiveMutation(security.MutationAuthParams{
			PaneID:              "core:default:t3",
			LeaseID:             leaseB.LeaseID,
			RequestedGeneration: 77,
			LiveGeneration:      77,
			StepupToken:         tokBNewer,
		})
		Expect(err).To(MatchError(security.ErrStepupExpired))

		auditSt, err := os.Lstat(auditPath)
		Expect(err).NotTo(HaveOccurred())
		Expect(auditSt.Mode().Perm()).To(Equal(os.FileMode(0o600)))

		rawAudit, err := os.ReadFile(auditPath)
		Expect(err).NotTo(HaveOccurred())
		auditText := string(rawAudit)
		Expect(auditText).NotTo(ContainSubstring(tokA))
		Expect(auditText).NotTo(ContainSubstring(tokBNewer))
		Expect(auditText).NotTo(ContainSubstring("data_b64"))
		Expect(auditText).To(ContainSubstring(`"event":"lease_acquired"`))
		Expect(auditText).To(ContainSubstring(`"event":"lease_denied"`))
		Expect(auditText).To(ContainSubstring(`"event":"lease_preempted"`))
		Expect(auditText).To(ContainSubstring(`"event":"input_relayed"`))
		Expect(auditText).To(ContainSubstring(`"byte_count":19`))
		Expect(auditText).To(ContainSubstring(`"event":"lease_expired"`))

		for _, line := range strings.Split(strings.TrimSpace(auditText), "\n") {
			var parsed map[string]any
			Expect(json.Unmarshal([]byte(line), &parsed)).To(Succeed())
		}
	})

	It("enforces session.create grammar, socket path budget, one-time nonce consumption, defer mode, TTL/skew/remote guards, and cross-operation isolation", func() {
		verifier, err := security.NewVerifier(key, clock)
		Expect(err).NotTo(HaveOccurred())

		maxName := strings.Repeat("a", 28)
		createClaims := validSessionCreateClaims("ops_01-dev")
		createTok, err := security.SignSessionCreateToken(key, createClaims)
		Expect(err).NotTo(HaveOccurred())

		takeoverTok, err := security.SignToken(key, validClaims())
		Expect(err).NotTo(HaveOccurred())
		paneCreateTok, err := security.SignCreateToken(key, validCreateClaims())
		Expect(err).NotTo(HaveOccurred())

		// Cross-operation replay rejected in both directions.
		_, err = verifier.Verify(security.VerifyParams{Token: createTok, ExpectedPaneID: "core:default:t3", LivePaneGeneration: 77})
		Expect(err).To(MatchError(security.ErrStepupRequired))
		_, err = verifier.VerifyCreate(security.VerifyCreateParams{
			Token:                createTok,
			ExpectedSessionID:    "core:ops_01-dev",
			ExpectedWorkspaceID:  "w1",
			ExpectedTargetPaneID: "p1",
			ExpectedMode:         "split-right",
			ExpectedCwd:          "",
			ExpectedCommand:      []string{},
		})
		Expect(err).To(MatchError(security.ErrStepupRequired))
		_, err = verifier.VerifySessionCreate(security.VerifySessionCreateParams{Token: takeoverTok, ExpectedSessionName: "ops_01-dev"})
		Expect(err).To(MatchError(security.ErrStepupRequired))
		_, err = verifier.VerifySessionCreate(security.VerifySessionCreateParams{Token: paneCreateTok, ExpectedSessionName: "ops_01-dev"})
		Expect(err).To(MatchError(security.ErrStepupRequired))

		// Invalid session names rejected even when signed identically.
		for _, badName := range []string{"", ".", "..", "a/b", "-lead", "Upper", "has.dot", strings.Repeat("a", 29)} {
			badClaims := validSessionCreateClaims(badName)
			badClaims.Nonce = "sess_create_bad_name_0123456789"
			badTok, signErr := security.SignSessionCreateToken(key, badClaims)
			Expect(signErr).NotTo(HaveOccurred())
			_, err = verifier.VerifySessionCreate(security.VerifySessionCreateParams{
				Token:               badTok,
				ExpectedSessionName: badName,
			})
			Expect(err).To(MatchError(security.ErrStepupRequired), "expected rejection for %q", badName)
		}

		// Socket path > 103 bytes rejected with config.ErrSocketPathTooLong without consuming nonce.
		overlongSock := "/" + strings.Repeat("x", config.MaxSocketPathBytes)
		_, err = verifier.VerifySessionCreate(security.VerifySessionCreateParams{
			Token:               createTok,
			ExpectedSessionName: "ops_01-dev",
			ResolvedSocketPath:  overlongSock,
		})
		Expect(err).To(MatchError(config.ErrSocketPathTooLong))

		// Mismatched session_name fails closed without consuming nonce.
		_, err = verifier.VerifySessionCreate(security.VerifySessionCreateParams{
			Token:               createTok,
			ExpectedSessionName: "other-session",
		})
		Expect(err).To(MatchError(security.ErrStepupRequired))

		// DeferNonceConsume verifies without consuming until ConsumeNonce is explicitly invoked.
		validSock := "/tmp/herdr-core/ops_01-dev/ops_01-dev.sock"
		mgr := security.NewLeaseManager(verifier, clock, security.NewMemoryAuditLogger(), nil)
		defer func() { _ = mgr.Close() }()

		got, err := mgr.VerifySessionCreate(security.VerifySessionCreateParams{
			Token:               createTok,
			ExpectedSessionName: "ops_01-dev",
			ResolvedSocketPath:  validSock,
			HeaderPrincipalRef:  createClaims.PrincipalRef,
			HeaderOrigin:        "local",
			DeferNonceConsume:   true,
		})
		Expect(err).NotTo(HaveOccurred())
		Expect(got.SessionName).To(Equal("ops_01-dev"))

		// Still unconsumed after deferred verify.
		_, err = mgr.VerifySessionCreate(security.VerifySessionCreateParams{
			Token:               createTok,
			ExpectedSessionName: "ops_01-dev",
			DeferNonceConsume:   true,
		})
		Expect(err).NotTo(HaveOccurred())

		// Consume once; immediate replay must fail under both deferred and immediate modes.
		Expect(mgr.ConsumeNonce(got.Nonce, got.ExpiresAt)).To(Succeed())
		_, err = mgr.VerifySessionCreate(security.VerifySessionCreateParams{
			Token:               createTok,
			ExpectedSessionName: "ops_01-dev",
			DeferNonceConsume:   true,
		})
		Expect(err).To(MatchError(security.ErrStepupRequired))
		_, err = mgr.VerifySessionCreate(security.VerifySessionCreateParams{
			Token:               createTok,
			ExpectedSessionName: "ops_01-dev",
		})
		Expect(err).To(MatchError(security.ErrStepupRequired))

		// 28-char boundary name passes immediate verify and consumes its nonce once.
		maxClaims := validSessionCreateClaims(maxName)
		maxClaims.Nonce = "sess_create_max_nonce_01234567"
		maxTok, err := security.SignSessionCreateToken(key, maxClaims)
		Expect(err).NotTo(HaveOccurred())
		_, err = verifier.VerifySessionCreate(security.VerifySessionCreateParams{Token: maxTok, ExpectedSessionName: maxName})
		Expect(err).NotTo(HaveOccurred())
		_, err = verifier.VerifySessionCreate(security.VerifySessionCreateParams{Token: maxTok, ExpectedSessionName: maxName})
		Expect(err).To(MatchError(security.ErrStepupRequired))

		// Properly signed unknown JSON field and trailing garbage tokens must be rejected by strict JSON decoding.
		signRawPayload := func(raw string) string {
			b64 := base64.RawURLEncoding.EncodeToString([]byte(raw))
			mac := hmac.New(sha256.New, key)
			_, _ = mac.Write([]byte("airlock.stepup/v1."))
			_, _ = mac.Write([]byte(b64))
			return "v1." + b64 + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
		}
		extraJSON := `{"v":1,"operation":"session.create","session_name":"ops","principal_ref":"gul-session:7f3c0d1e9a2b4c5d","client_session_id":"cs_0193df987c204a91","origin":"local","issued_at":1798000000,"expires_at":1798000300,"nonce":"sess_create_extra_0123456789ab","extra":true}`
		_, err = verifier.VerifySessionCreate(security.VerifySessionCreateParams{Token: signRawPayload(extraJSON), ExpectedSessionName: "ops"})
		Expect(err).To(MatchError(security.ErrStepupRequired))

		trailingJSON := `{"v":1,"operation":"session.create","session_name":"ops","principal_ref":"gul-session:7f3c0d1e9a2b4c5d","client_session_id":"cs_0193df987c204a91","origin":"local","issued_at":1798000000,"expires_at":1798000300,"nonce":"sess_create_trail_0123456789ab"}}`
		_, err = verifier.VerifySessionCreate(security.VerifySessionCreateParams{Token: signRawPayload(trailingJSON), ExpectedSessionName: "ops"})
		Expect(err).To(MatchError(security.ErrStepupRequired))

		// Signed MinInt64 issued_at must not bypass 300s TTL ceiling via int64 subtraction overflow.
		overflowClaims := validSessionCreateClaims("ovf-sess")
		overflowClaims.Nonce = "sess_create_ovf_0123456789abcd"
		overflowClaims.IssuedAt = math.MinInt64
		overflowClaims.ExpiresAt = t0.Unix() + 3600
		overflowTok, _ := security.SignSessionCreateToken(key, overflowClaims)
		_, err = verifier.VerifySessionCreate(security.VerifySessionCreateParams{Token: overflowTok, ExpectedSessionName: "ovf-sess"})
		Expect(err).To(MatchError(security.ErrStepupRequired))

		// Skew > 5s, TTL > 300s, remote origin disabled, and expired token.
		skewed := validSessionCreateClaims("skew-sess")
		skewed.Nonce = "sess_create_skew_0123456789abc"
		skewed.IssuedAt = t0.Unix() + 6
		skewed.ExpiresAt = skewed.IssuedAt + 60
		skewTok, _ := security.SignSessionCreateToken(key, skewed)
		_, err = verifier.VerifySessionCreate(security.VerifySessionCreateParams{Token: skewTok, ExpectedSessionName: "skew-sess"})
		Expect(err).To(MatchError(security.ErrStepupRequired))

		longTTL := validSessionCreateClaims("long-sess")
		longTTL.Nonce = "sess_create_long_0123456789abc"
		longTTL.ExpiresAt = t0.Unix() + 301
		longTok, _ := security.SignSessionCreateToken(key, longTTL)
		_, err = verifier.VerifySessionCreate(security.VerifySessionCreateParams{Token: longTok, ExpectedSessionName: "long-sess"})
		Expect(err).To(MatchError(security.ErrStepupRequired))

		remoteClaims := validSessionCreateClaims("rem-sess")
		remoteClaims.Nonce = "sess_create_rem_0123456789abcd"
		remoteClaims.Origin = "remote"
		remoteTok, _ := security.SignSessionCreateToken(key, remoteClaims)
		_, err = verifier.VerifySessionCreate(security.VerifySessionCreateParams{Token: remoteTok, ExpectedSessionName: "rem-sess", RemoteTerminalEnabled: false})
		Expect(err).To(MatchError(security.ErrRemoteTerminalDisabled))
		_, err = verifier.VerifySessionCreate(security.VerifySessionCreateParams{Token: remoteTok, ExpectedSessionName: "rem-sess", RemoteTerminalEnabled: true})
		Expect(err).NotTo(HaveOccurred())

		expClaims := validSessionCreateClaims("exp-sess")
		expClaims.Nonce = "sess_create_exp_0123456789abcd"
		expTok, _ := security.SignSessionCreateToken(key, expClaims)
		clock.Advance(300 * time.Second)
		_, err = verifier.VerifySessionCreate(security.VerifySessionCreateParams{Token: expTok, ExpectedSessionName: "exp-sess"})
		Expect(err).To(MatchError(security.ErrStepupExpired))
	})

	It("unconditionally protects default session identifiers, validates session.delete bindings and replay, and redacts session audit logs", func() {
		verifier, err := security.NewVerifier(key, clock)
		Expect(err).NotTo(HaveOccurred())

		// Unconditional ErrDefaultSessionProtected regardless of empty/invalid/valid token or force: true.
		for _, protectedID := range []string{"default", "core:default", "default.sock", "core:default.sock", " core:default "} {
			Expect(security.IsDefaultSessionIdentifier(protectedID)).To(BeTrue())
			signedDefTok, signErr := security.SignSessionDeleteToken(key, validSessionDeleteClaims(protectedID, "purge", true))
			Expect(signErr).NotTo(HaveOccurred())

			for _, tok := range []string{"", "not-a-valid-token", signedDefTok} {
				_, err = verifier.VerifySessionDelete(security.VerifySessionDeleteParams{
					Token:             tok,
					ExpectedSessionID: protectedID,
					ExpectedMode:      "purge",
					ExpectedForce:     true,
				})
				Expect(err).To(MatchError(security.ErrDefaultSessionProtected))
			}
		}

		// Token claiming default session_id is rejected with ErrDefaultSessionProtected even when expected ID is non-default.
		defaultClaimsTok, err := security.SignSessionDeleteToken(key, validSessionDeleteClaims("core:default", "park", true))
		Expect(err).NotTo(HaveOccurred())
		_, err = verifier.VerifySessionDelete(security.VerifySessionDeleteParams{
			Token:             defaultClaimsTok,
			ExpectedSessionID: "core:ops",
			ExpectedMode:      "park",
			ExpectedForce:     true,
		})
		Expect(err).To(MatchError(security.ErrDefaultSessionProtected))

		// Non-canonical session_id formats must be rejected on session.delete even when signed identically.
		for _, badSessID := range []string{"ops", "core:bad.name", "core:-bad", "tui:ops", "core:" + strings.Repeat("a", 29)} {
			badDelTok, signErr := security.SignSessionDeleteToken(key, validSessionDeleteClaims(badSessID, "park", false))
			Expect(signErr).NotTo(HaveOccurred())
			_, err = verifier.VerifySessionDelete(security.VerifySessionDeleteParams{
				Token:             badDelTok,
				ExpectedSessionID: badSessID,
				ExpectedMode:      "park",
				ExpectedForce:     false,
			})
			Expect(err).To(MatchError(security.ErrStepupRequired), "expected rejection for %q", badSessID)
		}

		// Valid park (force: false) and purge (force: true) tokens + binding checks.
		parkClaims := validSessionDeleteClaims("core:ops", "park", false)
		parkTok, err := security.SignSessionDeleteToken(key, parkClaims)
		Expect(err).NotTo(HaveOccurred())

		// Cross-operation replay rejection.
		_, err = verifier.Verify(security.VerifyParams{Token: parkTok, ExpectedPaneID: "core:ops:t1", LivePaneGeneration: 1})
		Expect(err).To(MatchError(security.ErrStepupRequired))
		_, err = verifier.VerifyCreate(security.VerifyCreateParams{
			Token:                parkTok,
			ExpectedSessionID:    "core:ops",
			ExpectedWorkspaceID:  "w1",
			ExpectedTargetPaneID: "p1",
			ExpectedMode:         "split-right",
			ExpectedCwd:          "",
			ExpectedCommand:      []string{},
		})
		Expect(err).To(MatchError(security.ErrStepupRequired))
		_, err = verifier.VerifySessionCreate(security.VerifySessionCreateParams{Token: parkTok, ExpectedSessionName: "ops"})
		Expect(err).To(MatchError(security.ErrStepupRequired))

		createTok, _ := security.SignSessionCreateToken(key, validSessionCreateClaims("ops"))
		takeoverTok, _ := security.SignToken(key, validClaims())
		paneCreateTok, _ := security.SignCreateToken(key, validCreateClaims())
		for _, wrongOpTok := range []string{createTok, takeoverTok, paneCreateTok} {
			_, err = verifier.VerifySessionDelete(security.VerifySessionDeleteParams{
				Token:             wrongOpTok,
				ExpectedSessionID: "core:ops",
				ExpectedMode:      "park",
				ExpectedForce:     false,
			})
			Expect(err).To(MatchError(security.ErrStepupRequired))
		}

		// Mismatched session_id, mode, or force rejected without consuming nonce.
		_, err = verifier.VerifySessionDelete(security.VerifySessionDeleteParams{Token: parkTok, ExpectedSessionID: "core:other", ExpectedMode: "park", ExpectedForce: false})
		Expect(err).To(MatchError(security.ErrStepupRequired))
		_, err = verifier.VerifySessionDelete(security.VerifySessionDeleteParams{Token: parkTok, ExpectedSessionID: "core:ops", ExpectedMode: "purge", ExpectedForce: false})
		Expect(err).To(MatchError(security.ErrStepupRequired))
		_, err = verifier.VerifySessionDelete(security.VerifySessionDeleteParams{Token: parkTok, ExpectedSessionID: "core:ops", ExpectedMode: "park", ExpectedForce: true})
		Expect(err).To(MatchError(security.ErrStepupRequired))

		// Invalid mode rejected even if expected mode matches.
		badModeClaims := validSessionDeleteClaims("core:ops", "drop", false)
		badModeClaims.Nonce = "sess_delete_badmode_0123456789"
		badModeTok, _ := security.SignSessionDeleteToken(key, badModeClaims)
		_, err = verifier.VerifySessionDelete(security.VerifySessionDeleteParams{Token: badModeTok, ExpectedSessionID: "core:ops", ExpectedMode: "drop", ExpectedForce: false})
		Expect(err).To(MatchError(security.ErrStepupRequired))

		// Exact park match succeeds once, then replay rejected.
		gotPark, err := verifier.VerifySessionDelete(security.VerifySessionDeleteParams{
			Token:              parkTok,
			ExpectedSessionID:  "core:ops",
			ExpectedMode:       "park",
			ExpectedForce:      false,
			HeaderPrincipalRef: parkClaims.PrincipalRef,
			HeaderOrigin:       "local",
		})
		Expect(err).NotTo(HaveOccurred())
		Expect(gotPark.Mode).To(Equal("park"))
		Expect(gotPark.Force).To(BeFalse())
		_, err = verifier.VerifySessionDelete(security.VerifySessionDeleteParams{Token: parkTok, ExpectedSessionID: "core:ops", ExpectedMode: "park", ExpectedForce: false})
		Expect(err).To(MatchError(security.ErrStepupRequired))

		// Valid purge (force: true) token via LeaseManager.
		tmpDir := GinkgoT().TempDir()
		auditPath := filepath.Join(tmpDir, "logs", "takeover-audit.jsonl")
		audit := security.NewFileAuditLogger(auditPath)
		mgr := security.NewLeaseManager(verifier, clock, audit, nil)
		defer func() { _ = mgr.Close() }()

		purgeClaims := validSessionDeleteClaims("core:ops", "purge", true)
		purgeClaims.Nonce = "sess_delete_purge_0123456789ab"
		purgeTok, err := security.SignSessionDeleteToken(key, purgeClaims)
		Expect(err).NotTo(HaveOccurred())

		gotPurge, err := mgr.VerifySessionDelete(security.VerifySessionDeleteParams{
			Token:             purgeTok,
			ExpectedSessionID: "core:ops",
			ExpectedMode:      "purge",
			ExpectedForce:     true,
		})
		Expect(err).NotTo(HaveOccurred())
		Expect(gotPurge.Mode).To(Equal("purge"))
		Expect(gotPurge.Force).To(BeTrue())

		// Redacted session_created and session_deleted audit entries (zero token/key leaks, exact mode/forced).
		Expect(mgr.RecordSessionCreated("core:ops", gotPurge.PrincipalRef, gotPurge.Origin)).To(Succeed())
		Expect(mgr.RecordSessionDeleted("core:ops", "park", false, gotPark.PrincipalRef, gotPark.Origin)).To(Succeed())
		Expect(mgr.RecordSessionDeleted("core:ops", "purge", true, gotPurge.PrincipalRef, gotPurge.Origin)).To(Succeed())

		auditSt, err := os.Lstat(auditPath)
		Expect(err).NotTo(HaveOccurred())
		Expect(auditSt.Mode().Perm()).To(Equal(os.FileMode(0o600)))

		rawAudit, err := os.ReadFile(auditPath)
		Expect(err).NotTo(HaveOccurred())
		auditText := string(rawAudit)
		Expect(auditText).NotTo(ContainSubstring(parkTok))
		Expect(auditText).NotTo(ContainSubstring(purgeTok))
		Expect(auditText).NotTo(ContainSubstring("stepup"))
		Expect(auditText).NotTo(ContainSubstring(string(key)))

		lines := strings.Split(strings.TrimSpace(auditText), "\n")
		Expect(lines).To(HaveLen(3))

		var created, deletedPark, deletedPurge map[string]any
		Expect(json.Unmarshal([]byte(lines[0]), &created)).To(Succeed())
		Expect(created["event"]).To(Equal(security.AuditSessionCreated))
		Expect(created["session_id"]).To(Equal("core:ops"))
		Expect(created["principal_ref"]).To(Equal(gotPurge.PrincipalRef))
		Expect(created["origin"]).To(Equal("local"))

		Expect(json.Unmarshal([]byte(lines[1]), &deletedPark)).To(Succeed())
		Expect(deletedPark["event"]).To(Equal(security.AuditSessionDeleted))
		Expect(deletedPark["session_id"]).To(Equal("core:ops"))
		Expect(deletedPark["mode"]).To(Equal("park"))
		Expect(deletedPark["forced"]).To(Equal(false))

		Expect(json.Unmarshal([]byte(lines[2]), &deletedPurge)).To(Succeed())
		Expect(deletedPurge["event"]).To(Equal(security.AuditSessionDeleted))
		Expect(deletedPurge["session_id"]).To(Equal("core:ops"))
		Expect(deletedPurge["mode"]).To(Equal("purge"))
		Expect(deletedPurge["forced"]).To(Equal(true))
	})
})
