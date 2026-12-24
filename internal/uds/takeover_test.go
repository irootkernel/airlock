package uds_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"airlock/internal/config"
	"airlock/internal/herdr"
	"airlock/internal/security"
	"airlock/internal/uds"
)

type recordingHerdrClient struct {
	memHerdrClient
	sentInputs  [][]byte
	resizes     [][2]int
	resizeError error
}

func (r *recordingHerdrClient) SendInput(_ context.Context, _ string, data []byte) error {
	r.sentInputs = append(r.sentInputs, append([]byte(nil), data...))
	return nil
}

func (r *recordingHerdrClient) ResizeTerminal(_ context.Context, _ string, cols, rows int) error {
	if r.resizeError != nil {
		return r.resizeError
	}
	r.resizes = append(r.resizes, [2]int{cols, rows})
	return nil
}

var _ = Describe("UDS Step-Up HMAC takeover endpoints, 422 resize handling, and service.reload lease flushing", func() {
	It("enforces cryptographic stepup_token over advisory headers, relays input, returns 422 TARGET_INCOMPATIBLE on unsupported core resize, and revokes on expiry", func() {
		t0 := time.Unix(1798000000, 0).UTC()
		clock := security.NewManualClock(t0)
		key := bytes.Repeat([]byte{0x5a}, security.StepupKeySize)

		hcClient := &recordingHerdrClient{
			memHerdrClient: memHerdrClient{
				running: true,
				core:    herdr.CoreInfo{ID: "core_default", PID: 555, Version: "0.1.23"},
				terminals: []herdr.RawTerminal{
					{
						Address:          "t3",
						Name:             "worker-1",
						State:            "live",
						CreatedMs:        1798000000000,
						ProgramStartedMs: 1798000000500,
						Cwd:              "/Users/example/src/project",
					},
				},
			},
			resizeError: herdr.ErrTargetIncompatible,
		}
		const canonicalID = "core:default:t3"
		liveGen := herdr.ComputeCorePaneGeneration("core_default", "t3", 1798000000000, 1798000000500)
		bridge := herdr.NewBridge(hcClient, emptyGitResolver{}, func(p string) (string, error) { return p, nil }, clock.Now)

		tmpBase, err := os.MkdirTemp("/tmp", "al-tk-*")
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(func() { _ = os.RemoveAll(tmpBase) })

		paths, err := config.ResolvePaths(func(k string) string {
			if k == "AIRLOCK_HOME" {
				return filepath.Join(tmpBase, "home")
			}
			return ""
		})
		Expect(err).NotTo(HaveOccurred())

		builder := uds.NewDaemonHandlerBuilder("0.1.0", nil, nil, clock, bridge)
		handler, closer, err := builder(paths, "550e8400-e29b-41d4-a716-446655440000", key, config.DefaultConfig())
		Expect(err).NotTo(HaveOccurred())
		defer func() { _ = closer.Close() }()

		// 1. Advisory Aquarium-Auth-Strength: step-up header WITHOUT cryptographic stepup_token is rejected (403 STEPUP_REQUIRED).
		recNoTok := httptest.NewRecorder()
		reqNoTok := httptest.NewRequest(http.MethodPost, "http://localhost/api/v1/panes/"+canonicalID+"/takeover",
			strings.NewReader(fmt.Sprintf(`{"pane_generation":%d,"stepup_token":""}`, liveGen)))
		reqNoTok.Header.Set("Aquarium-Auth-Strength", "step-up")
		handler.ServeHTTP(recNoTok, reqNoTok)
		Expect(recNoTok.Code).To(Equal(http.StatusForbidden))
		Expect(recNoTok.Body.String()).To(ContainSubstring(`"STEPUP_REQUIRED"`))

		// 2. Acquire valid lease on canonical core:default:t3.
		tok, err := security.SignToken(key, security.StepupClaims{
			V:               1,
			PaneID:          canonicalID,
			PaneGeneration:  liveGen,
			PrincipalRef:    "gul-session:7f3c0d1e9a2b4c5d",
			ClientSessionID: "cs_0193df987c204a91",
			Origin:          "local",
			IssuedAt:        t0.Unix(),
			ExpiresAt:       t0.Unix() + 300,
			Nonce:           "8f4e2b1c9a0d7e6f5c4b3a2918273645",
		})
		Expect(err).NotTo(HaveOccurred())

		recAcq := httptest.NewRecorder()
		reqAcq := httptest.NewRequest(http.MethodPost, "http://localhost/api/v1/panes/"+canonicalID+"/takeover",
			strings.NewReader(fmt.Sprintf(`{"pane_generation":%d,"stepup_token":%q,"force_preempt":false}`, liveGen, tok)))
		reqAcq.Header.Set("Aquarium-Principal-Ref", "gul-session:7f3c0d1e9a2b4c5d")
		reqAcq.Header.Set("Aquarium-Origin", "local")
		handler.ServeHTTP(recAcq, reqAcq)
		Expect(recAcq.Code).To(Equal(http.StatusOK), recAcq.Body.String())

		var acqEnv struct {
			OK   bool `json:"ok"`
			Data struct {
				LeaseID string `json:"lease_id"`
			} `json:"data"`
		}
		Expect(json.Unmarshal(recAcq.Body.Bytes(), &acqEnv)).To(Succeed())
		Expect(acqEnv.OK).To(BeTrue())
		leaseID := acqEnv.Data.LeaseID
		Expect(leaseID).To(HavePrefix("lease_"))

		// Verify tether advisory read-only lock check works on both canonical core:default:t3 and legacy bare t3!
		for _, lookupID := range []string{canonicalID, "t3"} {
			recLock := httptest.NewRecorder()
			reqLock := httptest.NewRequest(http.MethodGet, "http://localhost/api/v1/panes/"+lookupID, nil)
			handler.ServeHTTP(recLock, reqLock)
			Expect(recLock.Code).To(Equal(http.StatusOK))
			Expect(recLock.Body.String()).To(ContainSubstring(`"locked":true`))
		}

		// 3. Relay input under active lease, and verify core:* resize returns 422 TARGET_INCOMPATIBLE.
		secretCommand := "yes --approve-tool\n"
		dataB64 := base64.StdEncoding.EncodeToString([]byte(secretCommand))
		recIn := httptest.NewRecorder()
		reqIn := httptest.NewRequest(http.MethodPost, "http://localhost/api/v1/panes/"+canonicalID+"/input",
			strings.NewReader(fmt.Sprintf(`{"lease_id":%q,"pane_generation":%d,"stepup_token":%q,"data_b64":%q}`, leaseID, liveGen, tok, dataB64)))
		handler.ServeHTTP(recIn, reqIn)
		Expect(recIn.Code).To(Equal(http.StatusOK), recIn.Body.String())
		Expect(hcClient.sentInputs).To(HaveLen(1))
		Expect(string(hcClient.sentInputs[0])).To(Equal(secretCommand))

		recRsz := httptest.NewRecorder()
		reqRsz := httptest.NewRequest(http.MethodPost, "http://localhost/api/v1/panes/"+canonicalID+"/resize",
			strings.NewReader(fmt.Sprintf(`{"lease_id":%q,"pane_generation":%d,"stepup_token":%q,"cols":132,"rows":42}`, leaseID, liveGen, tok)))
		handler.ServeHTTP(recRsz, reqRsz)
		Expect(recRsz.Code).To(Equal(http.StatusUnprocessableEntity), recRsz.Body.String())
		Expect(recRsz.Body.String()).To(ContainSubstring(`"TARGET_INCOMPATIBLE"`))

		// 4. Advance virtual clock 300s -> input immediately rejected with 403 STEPUP_EXPIRED, zero extra bytes sent to hc.
		clock.Advance(300 * time.Second)
		recExpired := httptest.NewRecorder()
		reqExpired := httptest.NewRequest(http.MethodPost, "http://localhost/api/v1/panes/"+canonicalID+"/input",
			strings.NewReader(fmt.Sprintf(`{"lease_id":%q,"pane_generation":%d,"stepup_token":%q,"data_b64":%q}`, leaseID, liveGen, tok, dataB64)))
		handler.ServeHTTP(recExpired, reqExpired)
		Expect(recExpired.Code).To(Equal(http.StatusForbidden))
		Expect(recExpired.Body.String()).To(ContainSubstring(`"STEPUP_EXPIRED"`))
		Expect(hcClient.sentInputs).To(HaveLen(1))

		// 5. service.reload rejects remote origin unconditionally even when remote_terminal_enabled is true.
		Expect(config.InitConfig(paths)).To(Succeed())
		Expect(os.WriteFile(paths.ConfigFile, []byte("remote_terminal_enabled: true\n"), 0o600)).To(Succeed())

		recReloadLocal := httptest.NewRecorder()
		reqReloadLocal := httptest.NewRequest(http.MethodPost, "http://localhost/api/v1/service/reload", nil)
		reqReloadLocal.Header.Set("Aquarium-Origin", "local")
		handler.ServeHTTP(recReloadLocal, reqReloadLocal)
		Expect(recReloadLocal.Code).To(Equal(http.StatusOK))

		recReloadRemote := httptest.NewRecorder()
		reqReloadRemote := httptest.NewRequest(http.MethodPost, "http://localhost/api/v1/service/reload", nil)
		reqReloadRemote.Header.Set("Aquarium-Origin", "remote")
		handler.ServeHTTP(recReloadRemote, reqReloadRemote)
		Expect(recReloadRemote.Code).To(Equal(http.StatusForbidden))
		Expect(recReloadRemote.Body.String()).To(ContainSubstring(`"REMOTE_TERMINAL_DISABLED"`))

		// 6. Verify takeover-audit.jsonl never contains typed characters or base64 data.
		auditBytes, err := os.ReadFile(paths.AuditLogPath)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(auditBytes)).NotTo(ContainSubstring("approve-tool"))
		Expect(string(auditBytes)).NotTo(ContainSubstring(dataB64))
		Expect(string(auditBytes)).NotTo(ContainSubstring(tok))
		Expect(string(auditBytes)).To(ContainSubstring(fmt.Sprintf(`"byte_count":%d`, len(secretCommand))))
	})
})
