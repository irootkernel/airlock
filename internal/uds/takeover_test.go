package uds_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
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
	createdRuns int
	startFn     func(sessionName string) error
	stopFn      func(sessionName string) error
	sendInputFn func(data []byte) error
	startCalls  []string
	stopCalls   []string
}

func (r *recordingHerdrClient) StartSession(_ context.Context, sessionName string) error {
	r.mu.Lock()
	r.startCalls = append(r.startCalls, sessionName)
	fn := r.startFn
	r.mu.Unlock()
	if fn != nil {
		return fn(sessionName)
	}
	return nil
}

func (r *recordingHerdrClient) StopSession(_ context.Context, sessionName string) error {
	if sessionName == "default" {
		return herdr.ErrDefaultSessionProtected
	}
	r.mu.Lock()
	r.stopCalls = append(r.stopCalls, sessionName)
	fn := r.stopFn
	r.mu.Unlock()
	if fn != nil {
		return fn(sessionName)
	}
	return nil
}

func (r *recordingHerdrClient) SendInput(_ context.Context, _, _ string, data []byte) error {
	r.mu.Lock()
	fn := r.sendInputFn
	r.sentInputs = append(r.sentInputs, append([]byte(nil), data...))
	r.mu.Unlock()
	if fn != nil {
		return fn(data)
	}
	return nil
}

func (r *recordingHerdrClient) ResizeTerminal(_ context.Context, _, _ string, cols, rows int) error {
	if r.resizeError != nil {
		return r.resizeError
	}
	r.resizes = append(r.resizes, [2]int{cols, rows})
	return nil
}

func (r *recordingHerdrClient) CreateTerminal(_ context.Context, sessionName, cwd, name string, command []string) (herdr.RawTerminal, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ensureMaps()
	r.createdRuns++
	addr := fmt.Sprintf("t%d", 10+r.createdRuns)
	if name == "" {
		name = addr
	}
	term := herdr.RawTerminal{
		Address:          addr,
		Name:             name,
		State:            "live",
		CreatedMs:        1798000010000,
		ProgramStartedMs: 1798000010100,
		Cwd:              cwd,
		Foreground:       &herdr.RawForeground{Cwd: cwd, Argv: command},
	}
	r.terminals[sessionName] = append(r.terminals[sessionName], term)
	return term, nil
}

var _ = Describe("UDS Step-Up HMAC takeover, workspaces.list, filtered panes.list, and user pane.create endpoints", func() {
	It("enforces cryptographic stepup_token over advisory headers, relays input, returns 422 TARGET_INCOMPATIBLE on unsupported core resize, and revokes on expiry", func() {
		t0 := time.Unix(1798000000, 0).UTC()
		clock := security.NewManualClock(t0)
		key := bytes.Repeat([]byte{0x5a}, security.StepupKeySize)

		hcClient := &recordingHerdrClient{
			memHerdrClient: memHerdrClient{
				running: true,
				core:    herdr.CoreInfo{ID: "core_default", PID: 555, Version: "0.1.23"},
				terminals: map[string][]herdr.RawTerminal{
					"default": {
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

		recNoTok := httptest.NewRecorder()
		reqNoTok := httptest.NewRequest(http.MethodPost, "http://localhost/api/v1/panes/"+canonicalID+"/takeover",
			strings.NewReader(fmt.Sprintf(`{"pane_generation":%d,"stepup_token":""}`, liveGen)))
		reqNoTok.Header.Set("Aquarium-Auth-Strength", "step-up")
		handler.ServeHTTP(recNoTok, reqNoTok)
		Expect(recNoTok.Code).To(Equal(http.StatusForbidden))
		Expect(recNoTok.Body.String()).To(ContainSubstring(`"STEPUP_REQUIRED"`))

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

		for _, lookupID := range []string{canonicalID, "t3"} {
			recLock := httptest.NewRecorder()
			reqLock := httptest.NewRequest(http.MethodGet, "http://localhost/api/v1/panes/"+lookupID, nil)
			handler.ServeHTTP(recLock, reqLock)
			Expect(recLock.Code).To(Equal(http.StatusOK))
			Expect(recLock.Body.String()).To(ContainSubstring(`"locked":true`))
		}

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

		clock.Advance(300 * time.Second)
		recExpired := httptest.NewRecorder()
		reqExpired := httptest.NewRequest(http.MethodPost, "http://localhost/api/v1/panes/"+canonicalID+"/input",
			strings.NewReader(fmt.Sprintf(`{"lease_id":%q,"pane_generation":%d,"stepup_token":%q,"data_b64":%q}`, leaseID, liveGen, tok, dataB64)))
		handler.ServeHTTP(recExpired, reqExpired)
		Expect(recExpired.Code).To(Equal(http.StatusForbidden))
		Expect(recExpired.Body.String()).To(ContainSubstring(`"STEPUP_EXPIRED"`))
		Expect(hcClient.sentInputs).To(HaveLen(1))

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

		auditBytes, err := os.ReadFile(paths.AuditLogPath)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(auditBytes)).NotTo(ContainSubstring("approve-tool"))
		Expect(string(auditBytes)).NotTo(ContainSubstring(dataB64))
		Expect(string(auditBytes)).NotTo(ContainSubstring(tok))
		Expect(string(auditBytes)).To(ContainSubstring(fmt.Sprintf(`"byte_count":%d`, len(secretCommand))))
	})

	It("serves workspaces.list, filtered panes.list, and stepup.key-verified pane.create across multiple herdr-core sessions", func() {
		t0 := time.Unix(1798000000, 0).UTC()
		clock := security.NewManualClock(t0)
		key := bytes.Repeat([]byte{0x6b}, security.StepupKeySize)

		tmpBase, err := os.MkdirTemp("/tmp", "al-cr-*")
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(func() { _ = os.RemoveAll(tmpBase) })

		realRepoDir := filepath.Join(tmpBase, "repo")
		Expect(os.MkdirAll(realRepoDir, 0o700)).To(Succeed())
		resolvedRepoDir, err := filepath.EvalSymlinks(realRepoDir)
		Expect(err).NotTo(HaveOccurred())
		workWSID := herdr.FormatWorkspaceID(herdr.RuntimeCore, "work", herdr.DeriveCoreWorkspaceLocalID(resolvedRepoDir))

		coreClient := &recordingHerdrClient{
			memHerdrClient: memHerdrClient{
				running: true,
				sessions: map[string]herdr.CoreInfo{
					"default": {ID: "core_default", PID: 555, Version: "0.1.23"},
					"work":    {ID: "core_work", PID: 556, Version: "0.1.23"},
				},
				terminals: map[string][]herdr.RawTerminal{
					"default": {
						{
							Address:          "t3",
							Name:             "bg-1",
							State:            "live",
							CreatedMs:        1798000000000,
							ProgramStartedMs: 1798000000500,
							Cwd:              resolvedRepoDir,
						},
					},
					"work": {
						{
							Address:          "t1",
							Name:             "c-worker-1",
							State:            "live",
							CreatedMs:        1798000000000,
							ProgramStartedMs: 1798000000500,
							Cwd:              resolvedRepoDir,
						},
					},
				},
			},
		}

		coreBridge := herdr.NewBridge(coreClient, emptyGitResolver{}, nil, clock.Now)
		router := herdr.NewRuntimeRouter(coreBridge)

		paths, err := config.ResolvePaths(func(k string) string {
			if k == "AIRLOCK_HOME" {
				return filepath.Join(tmpBase, "home")
			}
			return ""
		})
		Expect(err).NotTo(HaveOccurred())

		builder := uds.NewDaemonRouterHandlerBuilder("0.1.0", nil, nil, clock, router, nil)
		handler, closer, err := builder(paths, "550e8400-e29b-41d4-a716-446655440000", key, config.DefaultConfig())
		Expect(err).NotTo(HaveOccurred())
		defer func() { _ = closer.Close() }()

		// 1. GET /api/v1/workspaces and filtered GET /api/v1/panes across multi-session core.
		recWS := httptest.NewRecorder()
		handler.ServeHTTP(recWS, httptest.NewRequest(http.MethodGet, "http://localhost/api/v1/workspaces?session_id=core:work", nil))
		Expect(recWS.Code).To(Equal(http.StatusOK))
		Expect(recWS.Body.String()).To(ContainSubstring(fmt.Sprintf(`"workspace_id":%q`, workWSID)))

		recPanes := httptest.NewRecorder()
		handler.ServeHTTP(recPanes, httptest.NewRequest(http.MethodGet, "http://localhost/api/v1/panes?session_id=core:work&workspace_id="+workWSID, nil))
		Expect(recPanes.Code).To(Equal(http.StatusOK))
		Expect(recPanes.Body.String()).To(ContainSubstring(`"pane_id":"core:work:t1"`))
		Expect(recPanes.Body.String()).NotTo(ContainSubstring(`"core:default:t3"`))

		// Legacy tui: session_id is rejected with 400 INVALID_REQUEST.
		recLegacyTUI := httptest.NewRecorder()
		handler.ServeHTTP(recLegacyTUI, httptest.NewRequest(http.MethodGet, "http://localhost/api/v1/workspaces?session_id=tui:rk-aquarium", nil))
		Expect(recLegacyTUI.Code).To(Equal(http.StatusBadRequest))

		// 2. Aquarium-Actor: agent is rejected unconditionally with 400 INVALID_REQUEST.
		recAgent := httptest.NewRecorder()
		reqAgent := httptest.NewRequest(http.MethodPost, "http://localhost/api/v1/panes", strings.NewReader(`{}`))
		reqAgent.Header.Set("Aquarium-Actor", "agent")
		handler.ServeHTTP(recAgent, reqAgent)
		Expect(recAgent.Code).To(Equal(http.StatusBadRequest))

		// 3. Unanchored cwd == "" (both workspace_id and target_pane_id empty) is rejected with 400 INVALID_REQUEST.
		unanchoredTok, _ := security.SignCreateToken(key, security.CreateStepupClaims{
			V:               1,
			Operation:       security.OperationPaneCreate,
			SessionID:       "core:work",
			WorkspaceID:     "",
			TargetPaneID:    "",
			Mode:            "background",
			Cwd:             "",
			Command:         []string{},
			PrincipalRef:    "gul-session:7f3c0d1e9a2b4c5d",
			ClientSessionID: "cs_0193df987c204a91",
			Origin:          "local",
			IssuedAt:        t0.Unix(),
			ExpiresAt:       t0.Unix() + 300,
			Nonce:           "nonce_unanchored_0123456789ab",
		})
		recUnanchored := httptest.NewRecorder()
		handler.ServeHTTP(recUnanchored, httptest.NewRequest(
			http.MethodPost,
			"http://localhost/api/v1/panes",
			strings.NewReader(fmt.Sprintf(`{"session_id":"core:work","stepup_token":%q}`, unanchoredTok)),
		))
		Expect(recUnanchored.Code).To(Equal(http.StatusBadRequest))

		// 4. Layout mode on herdr-core returns 422 TARGET_INCOMPATIBLE.
		incompatTok, _ := security.SignCreateToken(key, security.CreateStepupClaims{
			V:               1,
			Operation:       security.OperationPaneCreate,
			SessionID:       "core:default",
			WorkspaceID:     "",
			TargetPaneID:    "core:default:t3",
			Mode:            "split-right",
			Cwd:             "",
			Command:         []string{},
			PrincipalRef:    "gul-session:7f3c0d1e9a2b4c5d",
			ClientSessionID: "cs_0193df987c204a91",
			Origin:          "local",
			IssuedAt:        t0.Unix(),
			ExpiresAt:       t0.Unix() + 300,
			Nonce:           "nonce_incompat_0123456789abcd",
		})
		recIncompat := httptest.NewRecorder()
		handler.ServeHTTP(recIncompat, httptest.NewRequest(
			http.MethodPost,
			"http://localhost/api/v1/panes",
			strings.NewReader(fmt.Sprintf(`{"session_id":"core:default","target_pane_id":"core:default:t3","mode":"split-right","stepup_token":%q}`, incompatTok)),
		))
		Expect(recIncompat.Code).To(Equal(http.StatusUnprocessableEntity))
		Expect(recIncompat.Body.String()).To(ContainSubstring(`"TARGET_INCOMPATIBLE"`))

		// 5. Valid anchored core:work pane.create succeeds once, logs redacted pane_created, and rejects replayed nonce with 403 STEPUP_REQUIRED.
		validWorkTok, _ := security.SignCreateToken(key, security.CreateStepupClaims{
			V:               1,
			Operation:       security.OperationPaneCreate,
			SessionID:       "core:work",
			WorkspaceID:     workWSID,
			TargetPaneID:    "core:work:t1",
			Mode:            "background",
			Cwd:             "",
			Command:         []string{"zsh", "-c", "secret-arg"},
			PrincipalRef:    "gul-session:7f3c0d1e9a2b4c5d",
			ClientSessionID: "cs_0193df987c204a91",
			Origin:          "local",
			IssuedAt:        t0.Unix(),
			ExpiresAt:       t0.Unix() + 300,
			Nonce:           "nonce_valid_work_0123456789ab",
		})
		createBody := fmt.Sprintf(
			`{"session_id":"core:work","workspace_id":%q,"target_pane_id":"core:work:t1","mode":"background","name":"shell-2","command":["zsh","-c","secret-arg"],"stepup_token":%q}`,
			workWSID, validWorkTok,
		)
		recCreate := httptest.NewRecorder()
		handler.ServeHTTP(recCreate, httptest.NewRequest(http.MethodPost, "http://localhost/api/v1/panes", strings.NewReader(createBody)))
		Expect(recCreate.Code).To(Equal(http.StatusOK), recCreate.Body.String())
		Expect(recCreate.Body.String()).To(ContainSubstring(`"pane_id":"core:work:t11"`))

		recReplay := httptest.NewRecorder()
		handler.ServeHTTP(recReplay, httptest.NewRequest(http.MethodPost, "http://localhost/api/v1/panes", strings.NewReader(createBody)))
		Expect(recReplay.Code).To(Equal(http.StatusForbidden))
		Expect(recReplay.Body.String()).To(ContainSubstring(`"STEPUP_REQUIRED"`))

		// 6. Valid anchored core:default background pane.create succeeds.
		validCoreTok, _ := security.SignCreateToken(key, security.CreateStepupClaims{
			V:               1,
			Operation:       security.OperationPaneCreate,
			SessionID:       "core:default",
			WorkspaceID:     "",
			TargetPaneID:    "core:default:t3",
			Mode:            "background",
			Cwd:             "",
			Command:         []string{},
			PrincipalRef:    "gul-session:7f3c0d1e9a2b4c5d",
			ClientSessionID: "cs_0193df987c204a91",
			Origin:          "local",
			IssuedAt:        t0.Unix(),
			ExpiresAt:       t0.Unix() + 300,
			Nonce:           "nonce_valid_core_0123456789ab",
		})
		recCoreCreate := httptest.NewRecorder()
		handler.ServeHTTP(recCoreCreate, httptest.NewRequest(
			http.MethodPost,
			"http://localhost/api/v1/panes",
			strings.NewReader(fmt.Sprintf(`{"session_id":"core:default","target_pane_id":"core:default:t3","name":"bg-2","stepup_token":%q}`, validCoreTok)),
		))
		Expect(recCoreCreate.Code).To(Equal(http.StatusOK), recCoreCreate.Body.String())
		Expect(recCoreCreate.Body.String()).To(ContainSubstring(`"pane_id":"core:default:t12"`))

		auditRaw, err := os.ReadFile(paths.AuditLogPath)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(auditRaw)).To(ContainSubstring(`"event":"pane_created"`))
		Expect(string(auditRaw)).NotTo(ContainSubstring("secret-arg"))
		Expect(string(auditRaw)).NotTo(ContainSubstring(validWorkTok))
	})

	It("enforces session.create/session.delete HMAC rules, default protection, live-pane safety, park/purge, stopped pane.create 409, and closed 4-field envelope", func() {
		t0 := time.Unix(1798000000, 0).UTC()
		clock := security.NewManualClock(t0)
		key := bytes.Repeat([]byte{0x7c}, security.StepupKeySize)

		tmpBase, err := os.MkdirTemp("/tmp", "al-sl-*")
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(func() { _ = os.RemoveAll(tmpBase) })

		xdgDir := filepath.Join(tmpBase, "xdg")
		stateDir := filepath.Join(xdgDir, "herdr-core")
		Expect(os.MkdirAll(stateDir, 0o700)).To(Succeed())

		getenv := func(k string) string {
			switch k {
			case "AIRLOCK_HOME":
				return filepath.Join(tmpBase, "home")
			case "XDG_STATE_HOME":
				return xdgDir
			default:
				return ""
			}
		}

		mockStops := map[string]func(){}
		liveCount := map[string]int{}
		startMockSock := func(name string, live int) {
			sockPath := filepath.Join(stateDir, name, name+".sock")
			Expect(os.MkdirAll(filepath.Dir(sockPath), 0o700)).To(Succeed())
			ln, lErr := net.Listen("unix", sockPath)
			Expect(lErr).NotTo(HaveOccurred())
			liveCount[name] = live
			done := make(chan struct{})
			go func() {
				defer close(done)
				for {
					c, aErr := ln.Accept()
					if aErr != nil {
						return
					}
					go func(conn net.Conn) {
						defer func() { _ = conn.Close() }()
						sc := bufio.NewScanner(conn)
						for sc.Scan() {
							var req struct {
								ID     int    `json:"id"`
								Method string `json:"method"`
							}
							if json.Unmarshal(sc.Bytes(), &req) != nil {
								return
							}
							var resp map[string]any
							switch req.Method {
							case "hello":
								resp = map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"generation": 1, "version": "0.1.23"}}
							case "server.status":
								resp = map[string]any{
									"jsonrpc": "2.0",
									"id":      req.ID,
									"result": map[string]any{
										"core":     map[string]any{"id": "core_" + name, "version": "0.1.23"},
										"pid":      os.Getpid(),
										"version":  "0.1.23",
										"live":     liveCount[name],
										"finished": 0,
									},
								}
							default:
								return
							}
							raw, _ := json.Marshal(resp)
							_, _ = conn.Write(append(raw, '\n'))
						}
					}(c)
				}
			}()
			mockStops[name] = func() {
				_ = ln.Close()
				<-done
				_ = os.Remove(sockPath)
			}
		}
		DeferCleanup(func() {
			for _, fn := range mockStops {
				fn()
			}
		})

		hcClient := &recordingHerdrClient{
			memHerdrClient: memHerdrClient{
				running: true,
				sessions: map[string]herdr.CoreInfo{
					"default": {ID: "core_default", PID: 555, Version: "0.1.23"},
				},
				terminals: map[string][]herdr.RawTerminal{
					"default": {
						{Address: "t1", Name: "shell", State: "live", CreatedMs: 1798000000000, ProgramStartedMs: 1798000000100, Cwd: tmpBase},
					},
				},
			},
		}
		hcClient.startFn = func(name string) error {
			startMockSock(name, 0)
			hcClient.mu.Lock()
			hcClient.sessions[name] = herdr.CoreInfo{ID: "core_" + name, PID: os.Getpid(), Version: "0.1.23"}
			hcClient.mu.Unlock()
			return nil
		}
		hcClient.stopFn = func(name string) error {
			if fn, ok := mockStops[name]; ok {
				fn()
				delete(mockStops, name)
			}
			hcClient.mu.Lock()
			delete(hcClient.sessions, name)
			hcClient.mu.Unlock()
			return nil
		}

		bridge := herdr.NewBridge(hcClient, emptyGitResolver{}, func(p string) (string, error) { return p, nil }, clock.Now)
		bridge.Getenv = getenv
		router := herdr.NewRuntimeRouter(bridge)

		paths, err := config.ResolvePaths(getenv)
		Expect(err).NotTo(HaveOccurred())

		builder := uds.NewDaemonRouterHandlerBuilder("0.1.0", getenv, nil, clock, router, nil)
		handler, closer, err := builder(paths, "550e8400-e29b-41d4-a716-446655440000", key, config.DefaultConfig())
		Expect(err).NotTo(HaveOccurred())
		defer func() { _ = closer.Close() }()

		// 1. GET /api/v1/panes/{pane_id} preserves strict closed 4-field airlock.envelope/v1.
		recPane := httptest.NewRecorder()
		handler.ServeHTTP(recPane, httptest.NewRequest(http.MethodGet, "http://localhost/api/v1/panes/core:default:t1", nil))
		Expect(recPane.Code).To(Equal(http.StatusOK))
		var top map[string]any
		Expect(json.Unmarshal(recPane.Body.Bytes(), &top)).To(Succeed())
		Expect(top).To(HaveLen(4))
		Expect(top).To(HaveKey("schema"))
		Expect(top).To(HaveKey("ok"))
		Expect(top).To(HaveKey("data"))
		Expect(top).To(HaveKey("request_id"))
		Expect(top["schema"]).To(Equal("airlock.envelope/v1"))

		// 2. Unconditional 403 DEFAULT_SESSION_PROTECTED on default / core:default / default.sock / core:default.sock (no token, remote origin, & force: true).
		for _, target := range []string{"default", "core:default", "default.sock", "core:default.sock"} {
			recDef := httptest.NewRecorder()
			reqDef := httptest.NewRequest(http.MethodDelete, "http://localhost/api/v1/sessions/"+target, strings.NewReader(`{"mode":"purge","force":true}`))
			reqDef.Header.Set("Aquarium-Origin", "remote")
			handler.ServeHTTP(recDef, reqDef)
			Expect(recDef.Code).To(Equal(http.StatusForbidden), "target=%s body=%s", target, recDef.Body.String())
			Expect(recDef.Body.String()).To(ContainSubstring(`"DEFAULT_SESSION_PROTECTED"`))
		}
		Expect(hcClient.stopCalls).To(BeEmpty())

		// 3. POST /api/v1/sessions (session.create) succeeds for "ops".
		createTok, err := security.SignSessionCreateToken(key, security.SessionCreateStepupClaims{
			V:               1,
			Operation:       security.OperationSessionCreate,
			SessionName:     "ops",
			PrincipalRef:    "gul-session:7f3c0d1e9a2b4c5d",
			ClientSessionID: "cs_0193df987c204a91",
			Origin:          "local",
			IssuedAt:        t0.Unix(),
			ExpiresAt:       t0.Unix() + 300,
			Nonce:           "nonce_sess_create_0123456789ab",
		})
		Expect(err).NotTo(HaveOccurred())
		recCreate := httptest.NewRecorder()
		handler.ServeHTTP(recCreate, httptest.NewRequest(http.MethodPost, "http://localhost/api/v1/sessions",
			strings.NewReader(fmt.Sprintf(`{"session_name":"ops","stepup_token":%q}`, createTok))))
		Expect(recCreate.Code).To(Equal(http.StatusOK), recCreate.Body.String())
		Expect(recCreate.Body.String()).To(ContainSubstring(`"session_id":"core:ops"`))
		Expect(recCreate.Body.String()).To(ContainSubstring(`"state":"running"`))

		// 4. Duplicate create returns 409 SESSION_ALREADY_RUNNING without consuming the new nonce.
		dupTok, err := security.SignSessionCreateToken(key, security.SessionCreateStepupClaims{
			V:               1,
			Operation:       security.OperationSessionCreate,
			SessionName:     "ops",
			PrincipalRef:    "gul-session:7f3c0d1e9a2b4c5d",
			ClientSessionID: "cs_0193df987c204a91",
			Origin:          "local",
			IssuedAt:        t0.Unix(),
			ExpiresAt:       t0.Unix() + 300,
			Nonce:           "nonce_sess_dup_0123456789abcd",
		})
		Expect(err).NotTo(HaveOccurred())
		recDup := httptest.NewRecorder()
		handler.ServeHTTP(recDup, httptest.NewRequest(http.MethodPost, "http://localhost/api/v1/sessions",
			strings.NewReader(fmt.Sprintf(`{"session_name":"ops","stepup_token":%q}`, dupTok))))
		Expect(recDup.Code).To(Equal(http.StatusConflict), recDup.Body.String())
		Expect(recDup.Body.String()).To(ContainSubstring(`"SESSION_ALREADY_RUNNING"`))
		Expect(hcClient.startCalls).To(HaveLen(1))

		// 5. Replayed createTok fails with 403 STEPUP_REQUIRED after stopping ops.
		parkTok, err := security.SignSessionDeleteToken(key, security.SessionDeleteStepupClaims{
			V:               1,
			Operation:       security.OperationSessionDelete,
			SessionID:       "core:ops",
			Mode:            "park",
			Force:           false,
			PrincipalRef:    "gul-session:7f3c0d1e9a2b4c5d",
			ClientSessionID: "cs_0193df987c204a91",
			Origin:          "local",
			IssuedAt:        t0.Unix(),
			ExpiresAt:       t0.Unix() + 300,
			Nonce:           "nonce_sess_park_0123456789abc",
		})
		Expect(err).NotTo(HaveOccurred())
		recPark := httptest.NewRecorder()
		handler.ServeHTTP(recPark, httptest.NewRequest(http.MethodDelete, "http://localhost/api/v1/sessions/core:ops",
			strings.NewReader(fmt.Sprintf(`{"mode":"park","force":false,"stepup_token":%q}`, parkTok))))
		Expect(recPark.Code).To(Equal(http.StatusOK), recPark.Body.String())
		Expect(recPark.Body.String()).To(ContainSubstring(`"mode":"park"`))
		_, statErr := os.Stat(filepath.Join(stateDir, "ops"))
		Expect(statErr).NotTo(HaveOccurred())

		recReplay := httptest.NewRecorder()
		handler.ServeHTTP(recReplay, httptest.NewRequest(http.MethodPost, "http://localhost/api/v1/sessions",
			strings.NewReader(fmt.Sprintf(`{"session_name":"ops","stepup_token":%q}`, createTok))))
		Expect(recReplay.Code).To(Equal(http.StatusForbidden))
		Expect(recReplay.Body.String()).To(ContainSubstring(`"STEPUP_REQUIRED"`))

		// 6. Restarting ops with the previously-unconsumed dupTok succeeds!
		recRestart := httptest.NewRecorder()
		handler.ServeHTTP(recRestart, httptest.NewRequest(http.MethodPost, "http://localhost/api/v1/sessions",
			strings.NewReader(fmt.Sprintf(`{"session_name":"ops","stepup_token":%q}`, dupTok))))
		Expect(recRestart.Code).To(Equal(http.StatusOK), recRestart.Body.String())

		// 7. Live pane safety: non-forced delete rejects with 409 SESSION_NOT_EMPTY reporting live_panes.
		liveCount["ops"] = 2
		hcClient.mu.Lock()
		hcClient.terminals["ops"] = []herdr.RawTerminal{
			{Address: "t1", Name: "w1", State: "live", Cwd: tmpBase},
			{Address: "t2", Name: "w2", State: "live", Cwd: tmpBase},
		}
		hcClient.mu.Unlock()
		notEmptyTok, err := security.SignSessionDeleteToken(key, security.SessionDeleteStepupClaims{
			V:               1,
			Operation:       security.OperationSessionDelete,
			SessionID:       "core:ops",
			Mode:            "purge",
			Force:           false,
			PrincipalRef:    "gul-session:7f3c0d1e9a2b4c5d",
			ClientSessionID: "cs_0193df987c204a91",
			Origin:          "local",
			IssuedAt:        t0.Unix(),
			ExpiresAt:       t0.Unix() + 300,
			Nonce:           "nonce_sess_notempty_012345678",
		})
		Expect(err).NotTo(HaveOccurred())
		recNotEmpty := httptest.NewRecorder()
		handler.ServeHTTP(recNotEmpty, httptest.NewRequest(http.MethodDelete, "http://localhost/api/v1/sessions/core:ops",
			strings.NewReader(fmt.Sprintf(`{"mode":"purge","force":false,"stepup_token":%q}`, notEmptyTok))))
		Expect(recNotEmpty.Code).To(Equal(http.StatusConflict), recNotEmpty.Body.String())
		Expect(recNotEmpty.Body.String()).To(ContainSubstring(`"SESSION_NOT_EMPTY"`))
		Expect(recNotEmpty.Body.String()).To(ContainSubstring(`live_panes=2`))

		// 8. Forced purge removes the session directory cleanly.
		purgeTok, err := security.SignSessionDeleteToken(key, security.SessionDeleteStepupClaims{
			V:               1,
			Operation:       security.OperationSessionDelete,
			SessionID:       "core:ops",
			Mode:            "purge",
			Force:           true,
			PrincipalRef:    "gul-session:7f3c0d1e9a2b4c5d",
			ClientSessionID: "cs_0193df987c204a91",
			Origin:          "local",
			IssuedAt:        t0.Unix(),
			ExpiresAt:       t0.Unix() + 300,
			Nonce:           "nonce_sess_purge_0123456789ab",
		})
		Expect(err).NotTo(HaveOccurred())
		recPurge := httptest.NewRecorder()
		handler.ServeHTTP(recPurge, httptest.NewRequest(http.MethodDelete, "http://localhost/api/v1/sessions/ops",
			strings.NewReader(fmt.Sprintf(`{"mode":"purge","force":true,"stepup_token":%q}`, purgeTok))))
		Expect(recPurge.Code).To(Equal(http.StatusOK), recPurge.Body.String())
		Expect(recPurge.Body.String()).To(ContainSubstring(`"deleted":true`))
		_, statErr = os.Stat(filepath.Join(stateDir, "ops"))
		Expect(os.IsNotExist(statErr)).To(BeTrue())

		// 9. pane.create on a stopped session returns 409 SESSION_STOPPED.
		hcClient.mu.Lock()
		hcClient.running = false
		hcClient.sessions = map[string]herdr.CoreInfo{}
		hcClient.mu.Unlock()
		stoppedCreateTok, err := security.SignCreateToken(key, security.CreateStepupClaims{
			V:               1,
			Operation:       security.OperationPaneCreate,
			SessionID:       "core:default",
			WorkspaceID:     "",
			TargetPaneID:    "core:default:t1",
			Mode:            "background",
			Cwd:             "",
			Command:         []string{},
			PrincipalRef:    "gul-session:7f3c0d1e9a2b4c5d",
			ClientSessionID: "cs_0193df987c204a91",
			Origin:          "local",
			IssuedAt:        t0.Unix(),
			ExpiresAt:       t0.Unix() + 300,
			Nonce:           "nonce_pane_stopped_0123456789",
		})
		Expect(err).NotTo(HaveOccurred())
		recStopped := httptest.NewRecorder()
		handler.ServeHTTP(recStopped, httptest.NewRequest(http.MethodPost, "http://localhost/api/v1/panes",
			strings.NewReader(fmt.Sprintf(`{"session_id":"core:default","target_pane_id":"core:default:t1","stepup_token":%q}`, stoppedCreateTok))))
		Expect(recStopped.Code).To(Equal(http.StatusConflict), recStopped.Body.String())
		Expect(recStopped.Body.String()).To(ContainSubstring(`"SESSION_STOPPED"`))

		// 10. Redacted audit entries for session_created and session_deleted contain zero token leakage.
		auditRaw, err := os.ReadFile(paths.AuditLogPath)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(auditRaw)).To(ContainSubstring(`"event":"session_created"`))
		Expect(string(auditRaw)).To(ContainSubstring(`"event":"session_deleted"`))
		Expect(string(auditRaw)).To(ContainSubstring(`"mode":"park"`))
		Expect(string(auditRaw)).To(ContainSubstring(`"mode":"purge"`))
		Expect(string(auditRaw)).To(ContainSubstring(`"forced":true`))
		Expect(string(auditRaw)).NotTo(ContainSubstring(createTok))
		Expect(string(auditRaw)).NotTo(ContainSubstring(parkTok))
		Expect(string(auditRaw)).NotTo(ContainSubstring(purgeTok))
	})

	It("normalizes bare session_id on pane.create (F4) and serializes pane.input with session delete (F2)", func() {
		t0 := time.Unix(1798000000, 0).UTC()
		clock := security.NewManualClock(t0)
		key := bytes.Repeat([]byte{0x6d}, security.StepupKeySize)

		tmpBase, err := os.MkdirTemp("/tmp", "al-f24-*")
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(func() { _ = os.RemoveAll(tmpBase) })

		xdgDir := filepath.Join(tmpBase, "xdg")
		stateDir := filepath.Join(xdgDir, "herdr-core")
		Expect(os.MkdirAll(filepath.Join(stateDir, "ops"), 0o700)).To(Succeed())

		getenv := func(k string) string {
			switch k {
			case "AIRLOCK_HOME":
				return filepath.Join(tmpBase, "home")
			case "XDG_STATE_HOME":
				return xdgDir
			default:
				return ""
			}
		}

		hcClient := &recordingHerdrClient{
			memHerdrClient: memHerdrClient{
				running: true,
				sessions: map[string]herdr.CoreInfo{
					"ops": {ID: "core_ops", PID: os.Getpid(), Version: "0.1.23"},
				},
				terminals: map[string][]herdr.RawTerminal{
					"ops": {
						{Address: "t5", Name: "w1", State: "live", CreatedMs: 1798000000000, ProgramStartedMs: 1798000000100, Cwd: tmpBase},
					},
				},
			},
		}
		bridge := herdr.NewBridge(hcClient, emptyGitResolver{}, func(p string) (string, error) { return p, nil }, clock.Now)
		bridge.Getenv = getenv
		router := herdr.NewRuntimeRouter(bridge)
		paths, err := config.ResolvePaths(getenv)
		Expect(err).NotTo(HaveOccurred())

		builder := uds.NewDaemonRouterHandlerBuilder("0.1.0", getenv, nil, clock, router, nil)
		handler, closer, err := builder(paths, "550e8400-e29b-41d4-a716-446655440000", key, config.DefaultConfig())
		Expect(err).NotTo(HaveOccurred())
		defer func() { _ = closer.Close() }()

		// F4: bare session_id "ops" with canonical "core:ops" signed token succeeds.
		bareTok, err := security.SignCreateToken(key, security.CreateStepupClaims{
			V:               1,
			Operation:       security.OperationPaneCreate,
			SessionID:       "core:ops",
			WorkspaceID:     "",
			TargetPaneID:    "",
			Mode:            "background",
			Cwd:             tmpBase,
			Command:         []string{},
			PrincipalRef:    "gul-session:7f3c0d1e9a2b4c5d",
			ClientSessionID: "cs_0193df987c204a91",
			Origin:          "local",
			IssuedAt:        t0.Unix(),
			ExpiresAt:       t0.Unix() + 300,
			Nonce:           "nonce_bare_sess_create_0123456",
		})
		Expect(err).NotTo(HaveOccurred())
		recBare := httptest.NewRecorder()
		handler.ServeHTTP(recBare, httptest.NewRequest(http.MethodPost, "http://localhost/api/v1/panes",
			strings.NewReader(fmt.Sprintf(`{"session_id":"ops","cwd":%q,"command":[],"stepup_token":%q}`, tmpBase, bareTok))))
		Expect(recBare.Code).To(Equal(http.StatusOK), recBare.Body.String())
		Expect(recBare.Body.String()).To(ContainSubstring(`"session_id":"core:ops"`))

		// F2: concurrent DeleteSession waits until in-flight pane.input finishes SendInput.
		panes, err := router.ListPanes(context.Background(), herdr.PaneFilter{SessionID: "core:ops"}, nil)
		Expect(err).NotTo(HaveOccurred())
		var targetGen uint64
		for _, p := range panes {
			if p.PaneID == "core:ops:t5" {
				targetGen = p.PaneGeneration
				break
			}
		}
		Expect(targetGen).To(BeNumerically(">", 0))

		takeTok, err := security.SignToken(key, security.StepupClaims{
			V:               1,
			PaneID:          "core:ops:t5",
			PaneGeneration:  targetGen,
			PrincipalRef:    "gul-session:7f3c0d1e9a2b4c5d",
			ClientSessionID: "cs_0193df987c204a91",
			Origin:          "local",
			IssuedAt:        t0.Unix(),
			ExpiresAt:       t0.Unix() + 300,
			Nonce:           "nonce_f2_takeover_0123456789ab",
		})
		Expect(err).NotTo(HaveOccurred())
		recTake := httptest.NewRecorder()
		handler.ServeHTTP(recTake, httptest.NewRequest(http.MethodPost, "http://localhost/api/v1/panes/core:ops:t5/takeover",
			strings.NewReader(fmt.Sprintf(`{"pane_generation":%d,"stepup_token":%q}`, targetGen, takeTok))))
		Expect(recTake.Code).To(Equal(http.StatusOK), recTake.Body.String())
		var takeResp struct {
			Data struct {
				LeaseID string `json:"lease_id"`
			} `json:"data"`
		}
		Expect(json.Unmarshal(recTake.Body.Bytes(), &takeResp)).To(Succeed())

		inStarted := make(chan struct{})
		releaseIn := make(chan struct{})
		stopEntered := make(chan struct{}, 1)
		hcClient.mu.Lock()
		hcClient.sendInputFn = func([]byte) error {
			close(inStarted)
			<-releaseIn
			return nil
		}
		hcClient.stopFn = func(string) error {
			select {
			case stopEntered <- struct{}{}:
			default:
			}
			return nil
		}
		hcClient.mu.Unlock()

		delTok, err := security.SignSessionDeleteToken(key, security.SessionDeleteStepupClaims{
			V:               1,
			Operation:       security.OperationSessionDelete,
			SessionID:       "core:ops",
			Mode:            "park",
			Force:           true,
			PrincipalRef:    "gul-session:7f3c0d1e9a2b4c5d",
			ClientSessionID: "cs_0193df987c204a91",
			Origin:          "local",
			IssuedAt:        t0.Unix(),
			ExpiresAt:       t0.Unix() + 300,
			Nonce:           "nonce_f2_delete_0123456789abcd",
		})
		Expect(err).NotTo(HaveOccurred())

		inDone := make(chan int, 1)
		go func() {
			recIn := httptest.NewRecorder()
			handler.ServeHTTP(recIn, httptest.NewRequest(http.MethodPost, "http://localhost/api/v1/panes/core:ops:t5/input",
				strings.NewReader(fmt.Sprintf(`{"lease_id":%q,"pane_generation":%d,"stepup_token":%q,"data_b64":%q}`,
					takeResp.Data.LeaseID, targetGen, takeTok, base64.StdEncoding.EncodeToString([]byte("x"))))))
			inDone <- recIn.Code
		}()
		<-inStarted

		delDone := make(chan int, 1)
		go func() {
			recDel := httptest.NewRecorder()
			handler.ServeHTTP(recDel, httptest.NewRequest(http.MethodDelete, "http://localhost/api/v1/sessions/core:ops",
				strings.NewReader(fmt.Sprintf(`{"mode":"park","force":true,"stepup_token":%q}`, delTok))))
			delDone <- recDel.Code
		}()

		Consistently(stopEntered, 100*time.Millisecond, 10*time.Millisecond).ShouldNot(Receive())
		close(releaseIn)
		Eventually(inDone, 2*time.Second).Should(Receive(Equal(http.StatusOK)))
		Eventually(delDone, 2*time.Second).Should(Receive(Equal(http.StatusOK)))
		Expect(stopEntered).To(Receive())
	})
})
