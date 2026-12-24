package security_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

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
})
