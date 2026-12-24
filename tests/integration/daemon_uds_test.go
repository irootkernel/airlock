package integration_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"airlock/internal/config"
	"airlock/internal/daemon"
	"airlock/internal/security"
	"airlock/internal/uds"
)

func newUDSHTTPClient(socketPath string) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socketPath)
			},
		},
		Timeout: 3 * time.Second,
	}
}

var _ = Describe("Local UDS daemon lifecycle, Gul I1/I3 bridge, multi-client race, and fakehc survival", func() {
	var (
		shortRoot string
		paths     config.Paths
	)

	BeforeEach(func() {
		var err error
		shortRoot, err = os.MkdirTemp("/tmp", "al-u-*")
		Expect(err).NotTo(HaveOccurred())

		paths, err = config.ResolvePaths(func(k string) string {
			if k == "AIRLOCK_HOME" {
				return filepath.Join(shortRoot, "h")
			}
			return ""
		})
		Expect(err).NotTo(HaveOccurred())
		Expect(len(paths.SocketPath)).To(BeNumerically("<=", config.MaxSocketPathBytes))
	})

	AfterEach(func() {
		if shortRoot != "" {
			_ = os.RemoveAll(shortRoot)
		}
	})

	It("serves Gul I1/I3 over 0600 UDS without workspace_roots, prefers foreground.cwd, enforces 16-way single-writer takeover, routes hc send --force & hc keys, returns 422 on core resize, and leaves fakehc alive", func() {
		hcProc := exec.Command(fakeHCBin, "__hold_alive__")
		Expect(hcProc.Start()).To(Succeed())
		DeferCleanup(func() {
			if hcProc.Process != nil {
				_ = hcProc.Process.Kill()
				_, _ = hcProc.Process.Wait()
			}
		})

		launchDir := filepath.Join(shortRoot, "launch")
		activeDir := filepath.Join(shortRoot, "active")
		scratchDir := filepath.Join(shortRoot, "scratch")
		Expect(os.MkdirAll(launchDir, 0o700)).To(Succeed())
		Expect(os.MkdirAll(activeDir, 0o700)).To(Succeed())
		Expect(os.MkdirAll(scratchDir, 0o700)).To(Succeed())

		// Write 3-key config.yaml (zero workspace_roots).
		Expect(config.InitConfig(paths)).To(Succeed())
		cfgBody := "scrollback_lines: 200\nremote_terminal_enabled: false\naudit_retention_days: 14\n"
		Expect(os.WriteFile(paths.ConfigFile, []byte(cfgBody), 0o600)).To(Succeed())

		// Prepare fakehc state file with 2 herdr-managed terminals (t1 in scratchDir and blocked worker t3 whose foreground.cwd moved to activeDir).
		stateFile := filepath.Join(shortRoot, "fakehc-state.json")
		initialState := map[string]any{
			"running":  true,
			"core_id":  "core_int",
			"core_pid": hcProc.Process.Pid,
			"version":  "0.1.23",
			"panes": []map[string]any{
				{
					"address":            "t1",
					"name":               "scratch-zsh",
					"state":              "live",
					"created_ms":         1798000000000,
					"cwd":                scratchDir,
					"pid":                2001,
					"program_started_ms": 1798000000100,
					"turn":               1,
					"reported":           false,
					"status":             nil,
					"scrollback":         []string{"scratch shell"},
				},
				{
					"address":            "t3",
					"name":               "worker-1",
					"state":              "live",
					"created_ms":         1798000000000,
					"cwd":                launchDir,
					"foreground":         map[string]any{"cwd": activeDir, "pid": 2010},
					"pid":                2003,
					"program_started_ms": 1798000000500,
					"turn":               3,
					"reported":           true,
					"status": map[string]any{
						"state": "blocked",
						"kind":  "permission",
						"app":   "claude",
						"msg":   "awaiting approval",
					},
					"labels": map[string]string{
						"subagent_pane": "1",
						"aq_context":    "aq:aquarium:epic:EPIC-005",
					},
					"scrollback": []string{"step 1", "allow tool? [y/n]"},
				},
			},
		}
		rawInitial, err := json.Marshal(initialState)
		Expect(err).NotTo(HaveOccurred())
		Expect(os.WriteFile(stateFile, rawInitial, 0o600)).To(Succeed())

		envSlice := append(
			os.Environ(),
			"AIRLOCK_HOME="+paths.Home,
			"AIRLOCK_HC_BIN="+fakeHCBin,
			"FAKE_HC_STATE_FILE="+stateFile,
			`AQUARIUM_CONTEXT={"v":1,"refs":["aq:aquarium:epic:EPIC-999"]}`,
		)
		getenv := func(k string) string {
			switch k {
			case "AIRLOCK_HOME":
				return paths.Home
			case "AIRLOCK_HC_BIN":
				return fakeHCBin
			case "FAKE_HC_STATE_FILE":
				return stateFile
			default:
				return os.Getenv(k)
			}
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		builder := uds.NewDaemonHandlerBuilder("0.1.0", getenv, func() []string { return envSlice }, nil, nil)
		errCh := make(chan error, 1)
		go func() {
			errCh <- daemon.RunForeground(ctx, paths, "0.1.0", builder)
		}()

		Eventually(func() string {
			rep, stErr := daemon.Status(paths)
			if stErr != nil {
				return ""
			}
			return rep.ServiceState
		}, 3*time.Second, 20*time.Millisecond).Should(Equal("running"))

		sockInfo, err := os.Lstat(paths.SocketPath)
		Expect(err).NotTo(HaveOccurred())
		Expect(sockInfo.Mode().Perm()).To(Equal(os.FileMode(0o600)))

		stepupKey, err := security.ReadStepupKey(paths.StepupKeyPath)
		Expect(err).NotTo(HaveOccurred())

		dupCtx, dupCancel := context.WithCancel(context.Background())
		defer dupCancel()
		Expect(daemon.RunForeground(dupCtx, paths, "0.1.0", builder)).To(MatchError(daemon.ErrAlreadyRunning))

		client := newUDSHTTPClient(paths.SocketPath)

		// 1. Both herdr-managed terminals (core:default:t1 and core:default:t3) are bridged without workspace_roots, and legacy bare /panes/t1 resolves cleanly.
		respBareT1, err := client.Get("http://localhost/api/v1/panes/t1")
		Expect(err).NotTo(HaveOccurred())
		_ = respBareT1.Body.Close()
		Expect(respBareT1.StatusCode).To(Equal(http.StatusOK))

		// 2. Blocked worker pane core:default:t3 reflects foreground.cwd (activeDir) over launchDir.
		respPanes, err := client.Get("http://localhost/api/v1/panes?state=blocked")
		Expect(err).NotTo(HaveOccurred())
		var panesEnv struct {
			OK   bool `json:"ok"`
			Data struct {
				Panes []struct {
					PaneID         string `json:"pane_id"`
					Cwd            string `json:"cwd"`
					PaneGeneration uint64 `json:"pane_generation"`
				} `json:"panes"`
			} `json:"data"`
		}
		Expect(json.NewDecoder(respPanes.Body).Decode(&panesEnv)).To(Succeed())
		_ = respPanes.Body.Close()
		Expect(panesEnv.OK).To(BeTrue())
		Expect(panesEnv.Data.Panes).To(HaveLen(1))
		Expect(panesEnv.Data.Panes[0].PaneID).To(Equal("core:default:t3"))
		Expect(panesEnv.Data.Panes[0].Cwd).To(Equal(activeDir))
		liveGen := panesEnv.Data.Panes[0].PaneGeneration
		Expect(liveGen).To(BeNumerically(">=", uint64(1)))

		// 3. Read-only NDJSON pane.watch snapshot over UDS.
		watchCtx, watchCancel := context.WithCancel(context.Background())
		watchReq, err := http.NewRequestWithContext(watchCtx, http.MethodGet, "http://localhost/api/v1/panes/core:default:t3/watch?tail_lines=10", nil)
		Expect(err).NotTo(HaveOccurred())
		watchResp, err := client.Do(watchReq)
		Expect(err).NotTo(HaveOccurred())
		scanner := bufio.NewScanner(watchResp.Body)
		Expect(scanner.Scan()).To(BeTrue())
		Expect(scanner.Text()).To(ContainSubstring(`"type":"snapshot"`))
		watchCancel()
		_ = watchResp.Body.Close()

		// 4. 16-client concurrent takeover race: strictly 1 wins (200 OK), 15 lose (409 TAKEOVER_LOCKED).
		const contenders = 16
		var (
			wg           sync.WaitGroup
			wins         atomic.Int32
			lockedErrors atomic.Int32
			winnerMu     sync.Mutex
			winnerLease  string
			winnerToken  string
		)
		nowUnix := time.Now().Unix()
		for idx := range contenders {
			wg.Add(1)
			go func(workerIdx int) {
				defer wg.Done()
				tok, signErr := security.SignToken(stepupKey, security.StepupClaims{
					V:               1,
					PaneID:          "core:default:t3",
					PaneGeneration:  liveGen,
					PrincipalRef:    fmt.Sprintf("gul-session:contender_%02d_abcdef12", workerIdx),
					ClientSessionID: fmt.Sprintf("cs_contender_%02d_9999", workerIdx),
					Origin:          "local",
					IssuedAt:        nowUnix,
					ExpiresAt:       nowUnix + 2,
					Nonce:           fmt.Sprintf("nonce_contender_%02d_0123456789", workerIdx),
				})
				if signErr != nil {
					return
				}
				body := fmt.Sprintf(`{"pane_generation":%d,"stepup_token":%q,"force_preempt":false}`, liveGen, tok)
				c := newUDSHTTPClient(paths.SocketPath)
				resp, reqErr := c.Post("http://localhost/api/v1/panes/core:default:t3/takeover", "application/json", strings.NewReader(body))
				if reqErr != nil {
					return
				}
				defer func() { _ = resp.Body.Close() }()
				switch resp.StatusCode {
				case http.StatusOK:
					wins.Add(1)
					var env struct {
						Data struct {
							LeaseID string `json:"lease_id"`
						} `json:"data"`
					}
					if json.NewDecoder(resp.Body).Decode(&env) == nil {
						winnerMu.Lock()
						winnerLease = env.Data.LeaseID
						winnerToken = tok
						winnerMu.Unlock()
					}
				case http.StatusConflict:
					lockedErrors.Add(1)
				}
			}(idx)
		}
		wg.Wait()
		Expect(wins.Load()).To(Equal(int32(1)))
		Expect(lockedErrors.Load()).To(Equal(int32(contenders - 1)))
		Expect(winnerLease).To(HavePrefix("lease_"))

		// 5. Winner relays newline-submitted dialog answer ("y\n" -> hc send --force) AND navigation key ("\x1b[B" -> hc keys down);
		// resize on core:* returns 422 TARGET_INCOMPATIBLE without invoking fakehc resize!
		for _, payload := range []string{"y\n", "\x1b[B"} {
			inBody := fmt.Sprintf(
				`{"lease_id":%q,"pane_generation":%d,"stepup_token":%q,"data_b64":%q}`,
				winnerLease,
				liveGen,
				winnerToken,
				base64.StdEncoding.EncodeToString([]byte(payload)),
			)
			inResp, reqErr := client.Post("http://localhost/api/v1/panes/core:default:t3/input", "application/json", strings.NewReader(inBody))
			Expect(reqErr).NotTo(HaveOccurred())
			_ = inResp.Body.Close()
			Expect(inResp.StatusCode).To(Equal(http.StatusOK))
		}

		rszBody := fmt.Sprintf(`{"lease_id":%q,"pane_generation":%d,"stepup_token":%q,"cols":120,"rows":40}`, winnerLease, liveGen, winnerToken)
		rszResp, err := client.Post("http://localhost/api/v1/panes/core:default:t3/resize", "application/json", strings.NewReader(rszBody))
		Expect(err).NotTo(HaveOccurred())
		_ = rszResp.Body.Close()
		Expect(rszResp.StatusCode).To(Equal(http.StatusUnprocessableEntity))

		// 6. Wait via read-only pane.status until the 2s lease expires (takeover.locked == false),
		// then prove subsequent pane.input is immediately rejected (403 STEPUP_EXPIRED).
		Eventually(func() bool {
			r, getErr := client.Get("http://localhost/api/v1/panes/core:default:t3")
			if getErr != nil {
				return true
			}
			defer func() { _ = r.Body.Close() }()
			var stEnv struct {
				Data struct {
					Pane struct {
						Takeover struct {
							Locked bool `json:"locked"`
						} `json:"takeover"`
					} `json:"pane"`
				} `json:"data"`
			}
			if json.NewDecoder(r.Body).Decode(&stEnv) != nil {
				return true
			}
			return stEnv.Data.Pane.Takeover.Locked
		}, 4*time.Second, 100*time.Millisecond).Should(BeFalse())

		lateBody := fmt.Sprintf(
			`{"lease_id":%q,"pane_generation":%d,"stepup_token":%q,"data_b64":%q}`,
			winnerLease,
			liveGen,
			winnerToken,
			base64.StdEncoding.EncodeToString([]byte("late\n")),
		)
		lateResp, err := client.Post("http://localhost/api/v1/panes/core:default:t3/input", "application/json", strings.NewReader(lateBody))
		Expect(err).NotTo(HaveOccurred())
		_ = lateResp.Body.Close()
		Expect(lateResp.StatusCode).To(Equal(http.StatusForbidden))

		// Inspect fakehc state file: send --force + keys delivered, AQUARIUM_CONTEXT stripped, zero invasive/resize violations.
		rawStateAfter, err := os.ReadFile(stateFile)
		Expect(err).NotTo(HaveOccurred())
		var afterState struct {
			SentInputs []struct {
				Method             string   `json:"method"`
				Force              bool     `json:"force"`
				Address            string   `json:"address"`
				Data               string   `json:"data"`
				Keys               []string `json:"keys"`
				HadAquariumContext bool     `json:"had_aquarium_context"`
			} `json:"sent_inputs"`
			Violations []string `json:"violations"`
		}
		Expect(json.Unmarshal(rawStateAfter, &afterState)).To(Succeed())
		Expect(afterState.Violations).To(BeEmpty())
		Expect(afterState.SentInputs).To(HaveLen(2))
		Expect(afterState.SentInputs[0].Method).To(Equal("send"))
		Expect(afterState.SentInputs[0].Force).To(BeTrue())
		Expect(afterState.SentInputs[0].Data).To(Equal("y"))
		Expect(afterState.SentInputs[0].HadAquariumContext).To(BeFalse())
		Expect(afterState.SentInputs[1].Method).To(Equal("keys"))
		Expect(afterState.SentInputs[1].Keys).To(Equal([]string{"down"}))
		Expect(afterState.SentInputs[1].HadAquariumContext).To(BeFalse())

		auditSt, err := os.Lstat(paths.AuditLogPath)
		Expect(err).NotTo(HaveOccurred())
		Expect(auditSt.Mode().Perm()).To(Equal(os.FileMode(0o600)))
		auditRaw, err := os.ReadFile(paths.AuditLogPath)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(auditRaw)).NotTo(ContainSubstring(winnerToken))
		Expect(string(auditRaw)).To(ContainSubstring(`"byte_count":2`))

		cancel()
		Expect(<-errCh).NotTo(HaveOccurred())
		Expect(syscall.Kill(hcProc.Process.Pid, 0)).To(Succeed())
	})

	It("bridges multi-session fakeherdr (rk-aquarium, rk-product) over UDS with recent-unwrapped watch, non-newline send-text/send-keys takeover, and takeover resize", func() {
		aqDir := filepath.Join(shortRoot, "aq-repo")
		prodDir := filepath.Join(shortRoot, "prod-repo")
		Expect(os.MkdirAll(aqDir, 0o700)).To(Succeed())
		Expect(os.MkdirAll(prodDir, 0o700)).To(Succeed())

		herdrStateFile := filepath.Join(shortRoot, "fakeherdr-state.json")
		herdrInitial := map[string]any{
			"sessions": []map[string]any{
				{
					"name":     "rk-aquarium",
					"running":  true,
					"pid":      41200,
					"version":  "0.9.5",
					"protocol": 22,
					"workspaces": []map[string]any{
						{
							"id":   "w1",
							"name": "airlock",
							"worktree": map[string]any{
								"repo_root":     aqDir,
								"checkout_path": aqDir,
							},
						},
					},
					"tabs": []map[string]any{
						{"id": "w1:t1", "workspace_id": "w1", "name": "main", "focused": true, "pane_ids": []string{"w1:p1"}},
					},
					"panes": []map[string]any{
						{
							"id":                "w1:p1",
							"workspace_id":      "w1",
							"tab_id":            "w1:t1",
							"name":              "claude-aq",
							"cwd":               aqDir,
							"foreground_cwd":    aqDir,
							"agent":             "claude",
							"agent_status":      "blocked",
							"agent_session_key": "sess_aq_1",
							"scrollback":        []string{"aq line 1", "aq prompt?"},
						},
					},
				},
				{
					"name":               "rk-product",
					"running":            true,
					"pid":                41288,
					"version":            "0.9.5",
					"protocol":           22,
					"resize_unsupported": true,
					"workspaces": []map[string]any{
						{
							"id":   "w1",
							"name": "product",
							"worktree": map[string]any{
								"repo_root":     prodDir,
								"checkout_path": prodDir,
							},
						},
					},
					"tabs": []map[string]any{
						{"id": "w1:t1", "workspace_id": "w1", "name": "dev", "focused": true, "pane_ids": []string{"w1:p1"}},
					},
					"panes": []map[string]any{
						{
							"id":                "w1:p1",
							"workspace_id":      "w1",
							"tab_id":            "w1:t1",
							"name":              "codex-prod",
							"cwd":               prodDir,
							"agent":             "codex",
							"agent_status":      map[string]any{"state": "working", "msg": "building"},
							"agent_session_key": "sess_prod_1",
							"scrollback":        []string{"prod output"},
						},
					},
				},
			},
		}
		rawHerdr, err := json.Marshal(herdrInitial)
		Expect(err).NotTo(HaveOccurred())
		Expect(os.WriteFile(herdrStateFile, rawHerdr, 0o600)).To(Succeed())

		hcStateFile := filepath.Join(shortRoot, "fakehc-stopped.json")
		Expect(os.WriteFile(hcStateFile, []byte(`{"running":false}`), 0o600)).To(Succeed())

		envSlice := append(
			os.Environ(),
			"AIRLOCK_HOME="+paths.Home,
			"AIRLOCK_HERDR_BIN="+fakeHerdrBin,
			"FAKE_HERDR_STATE_FILE="+herdrStateFile,
			"AIRLOCK_HC_BIN="+fakeHCBin,
			"FAKE_HC_STATE_FILE="+hcStateFile,
			`AQUARIUM_CONTEXT={"v":1,"refs":["aq:aquarium:epic:EPIC-006"]}`,
		)
		getenv := func(k string) string {
			switch k {
			case "AIRLOCK_HOME":
				return paths.Home
			case "AIRLOCK_HERDR_BIN":
				return fakeHerdrBin
			case "FAKE_HERDR_STATE_FILE":
				return herdrStateFile
			case "AIRLOCK_HC_BIN":
				return fakeHCBin
			case "FAKE_HC_STATE_FILE":
				return hcStateFile
			default:
				return os.Getenv(k)
			}
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		builder := uds.NewDaemonHandlerBuilder("0.2.0", getenv, func() []string { return envSlice }, nil, nil)
		errCh := make(chan error, 1)
		go func() {
			errCh <- daemon.RunForeground(ctx, paths, "0.2.0", builder)
		}()

		Eventually(func() string {
			rep, stErr := daemon.Status(paths)
			if stErr != nil {
				return ""
			}
			return rep.ServiceState
		}, 3*time.Second, 20*time.Millisecond).Should(Equal("running"))

		stepupKey, err := security.ReadStepupKey(paths.StepupKeyPath)
		Expect(err).NotTo(HaveOccurred())
		client := newUDSHTTPClient(paths.SocketPath)

		respSess, err := client.Get("http://localhost/api/v1/sessions")
		Expect(err).NotTo(HaveOccurred())
		var sessEnv struct {
			OK   bool `json:"ok"`
			Data struct {
				Sessions []struct {
					SessionID string `json:"session_id"`
					Runtime   string `json:"runtime"`
				} `json:"sessions"`
			} `json:"data"`
		}
		Expect(json.NewDecoder(respSess.Body).Decode(&sessEnv)).To(Succeed())
		_ = respSess.Body.Close()
		Expect(sessEnv.OK).To(BeTrue())
		Expect(sessEnv.Data.Sessions).To(HaveLen(2))

		watchCtx, watchCancel := context.WithCancel(context.Background())
		watchReq, err := http.NewRequestWithContext(watchCtx, http.MethodGet, "http://localhost/api/v1/panes/tui:rk-aquarium:w1:p1/watch?tail_lines=5", nil)
		Expect(err).NotTo(HaveOccurred())
		watchResp, err := client.Do(watchReq)
		Expect(err).NotTo(HaveOccurred())
		scanner := bufio.NewScanner(watchResp.Body)
		Expect(scanner.Scan()).To(BeTrue())
		Expect(scanner.Text()).To(ContainSubstring(`"aq prompt?"`))
		watchCancel()
		_ = watchResp.Body.Close()

		respAq, err := client.Get("http://localhost/api/v1/panes/tui:rk-aquarium:w1:p1")
		Expect(err).NotTo(HaveOccurred())
		var aqEnv struct {
			Data struct {
				Pane struct {
					PaneGeneration uint64 `json:"pane_generation"`
				} `json:"pane"`
			} `json:"data"`
		}
		Expect(json.NewDecoder(respAq.Body).Decode(&aqEnv)).To(Succeed())
		_ = respAq.Body.Close()
		aqGen := aqEnv.Data.Pane.PaneGeneration

		nowUnix := time.Now().Unix()
		aqTok, err := security.SignToken(stepupKey, security.StepupClaims{
			V:               1,
			PaneID:          "tui:rk-aquarium:w1:p1",
			PaneGeneration:  aqGen,
			PrincipalRef:    "gul-session:tui_operator_12345678",
			ClientSessionID: "cs_tui_operator_01",
			Origin:          "local",
			IssuedAt:        nowUnix,
			ExpiresAt:       nowUnix + 120,
			Nonce:           "nonce_tui_aq_0123456789abcdef",
		})
		Expect(err).NotTo(HaveOccurred())

		acqResp, err := client.Post(
			"http://localhost/api/v1/panes/tui:rk-aquarium:w1:p1/takeover",
			"application/json",
			strings.NewReader(fmt.Sprintf(`{"pane_generation":%d,"stepup_token":%q,"force_preempt":false}`, aqGen, aqTok)),
		)
		Expect(err).NotTo(HaveOccurred())
		var leaseEnv struct {
			Data struct {
				LeaseID string `json:"lease_id"`
			} `json:"data"`
		}
		Expect(json.NewDecoder(acqResp.Body).Decode(&leaseEnv)).To(Succeed())
		_ = acqResp.Body.Close()
		Expect(acqResp.StatusCode).To(Equal(http.StatusOK))

		inBody := fmt.Sprintf(
			`{"lease_id":%q,"pane_generation":%d,"stepup_token":%q,"data_b64":%q}`,
			leaseEnv.Data.LeaseID,
			aqGen,
			aqTok,
			base64.StdEncoding.EncodeToString([]byte("echo hi")),
		)
		inResp, err := client.Post("http://localhost/api/v1/panes/tui:rk-aquarium:w1:p1/input", "application/json", strings.NewReader(inBody))
		Expect(err).NotTo(HaveOccurred())
		_ = inResp.Body.Close()
		Expect(inResp.StatusCode).To(Equal(http.StatusOK))

		rszResp, err := client.Post(
			"http://localhost/api/v1/panes/tui:rk-aquarium:w1:p1/resize",
			"application/json",
			strings.NewReader(fmt.Sprintf(`{"lease_id":%q,"pane_generation":%d,"stepup_token":%q,"cols":140,"rows":45}`, leaseEnv.Data.LeaseID, aqGen, aqTok)),
		)
		Expect(err).NotTo(HaveOccurred())
		_ = rszResp.Body.Close()
		Expect(rszResp.StatusCode).To(Equal(http.StatusOK))

		respProd, err := client.Get("http://localhost/api/v1/panes/tui:rk-product:w1:p1")
		Expect(err).NotTo(HaveOccurred())
		var prodEnv struct {
			Data struct {
				Pane struct {
					PaneGeneration uint64 `json:"pane_generation"`
				} `json:"pane"`
			} `json:"data"`
		}
		Expect(json.NewDecoder(respProd.Body).Decode(&prodEnv)).To(Succeed())
		_ = respProd.Body.Close()
		prodGen := prodEnv.Data.Pane.PaneGeneration

		prodTok, err := security.SignToken(stepupKey, security.StepupClaims{
			V:               1,
			PaneID:          "tui:rk-product:w1:p1",
			PaneGeneration:  prodGen,
			PrincipalRef:    "gul-session:tui_operator_12345678",
			ClientSessionID: "cs_tui_operator_01",
			Origin:          "local",
			IssuedAt:        nowUnix,
			ExpiresAt:       nowUnix + 120,
			Nonce:           "nonce_tui_pr_0123456789abcdef",
		})
		Expect(err).NotTo(HaveOccurred())
		prodAcq, err := client.Post(
			"http://localhost/api/v1/panes/tui:rk-product:w1:p1/takeover",
			"application/json",
			strings.NewReader(fmt.Sprintf(`{"pane_generation":%d,"stepup_token":%q,"force_preempt":false}`, prodGen, prodTok)),
		)
		Expect(err).NotTo(HaveOccurred())
		var prodLease struct {
			Data struct {
				LeaseID string `json:"lease_id"`
			} `json:"data"`
		}
		Expect(json.NewDecoder(prodAcq.Body).Decode(&prodLease)).To(Succeed())
		_ = prodAcq.Body.Close()

		prodRsz, err := client.Post(
			"http://localhost/api/v1/panes/tui:rk-product:w1:p1/resize",
			"application/json",
			strings.NewReader(fmt.Sprintf(`{"lease_id":%q,"pane_generation":%d,"stepup_token":%q,"cols":120,"rows":30}`, prodLease.Data.LeaseID, prodGen, prodTok)),
		)
		Expect(err).NotTo(HaveOccurred())
		_ = prodRsz.Body.Close()
		Expect(prodRsz.StatusCode).To(Equal(http.StatusUnprocessableEntity))

		afterRaw, err := os.ReadFile(herdrStateFile)
		Expect(err).NotTo(HaveOccurred())
		var afterHerdr struct {
			SentInputs []struct {
				Session            string `json:"session"`
				PaneID             string `json:"pane_id"`
				Method             string `json:"method"`
				Text               string `json:"text"`
				HadAquariumContext bool   `json:"had_aquarium_context"`
			} `json:"sent_inputs"`
			Resizes []struct {
				Session  string `json:"session"`
				Takeover bool   `json:"takeover"`
				Cols     int    `json:"cols"`
				Rows     int    `json:"rows"`
			} `json:"resizes"`
			Violations []string `json:"violations"`
		}
		Expect(json.Unmarshal(afterRaw, &afterHerdr)).To(Succeed())
		Expect(afterHerdr.Violations).To(BeEmpty())
		Expect(afterHerdr.SentInputs).To(HaveLen(1))
		Expect(afterHerdr.SentInputs[0].Method).To(Equal("send-text"))
		Expect(afterHerdr.SentInputs[0].Text).To(Equal("echo hi"))
		Expect(afterHerdr.SentInputs[0].HadAquariumContext).To(BeFalse())
		Expect(afterHerdr.Resizes).To(HaveLen(1))
		Expect(afterHerdr.Resizes[0].Takeover).To(BeTrue())
		Expect(afterHerdr.Resizes[0].Cols).To(Equal(140))

		// Verify GET /api/v1/workspaces and user-only POST /api/v1/panes (pane.create --no-focus + one-time nonce).
		wsResp, err := client.Get("http://localhost/api/v1/workspaces?session_id=tui:rk-aquarium")
		Expect(err).NotTo(HaveOccurred())
		var wsBody bytes.Buffer
		_, _ = wsBody.ReadFrom(wsResp.Body)
		_ = wsResp.Body.Close()
		Expect(wsResp.StatusCode).To(Equal(http.StatusOK))
		Expect(wsBody.String()).To(ContainSubstring(`"workspace_id":"tui:rk-aquarium:w1"`))

		createTok, err := security.SignCreateToken(stepupKey, security.CreateStepupClaims{
			V:               1,
			Operation:       security.OperationPaneCreate,
			SessionID:       "tui:rk-aquarium",
			WorkspaceID:     "tui:rk-aquarium:w1",
			TargetPaneID:    "tui:rk-aquarium:w1:p1",
			Mode:            "split-right",
			Cwd:             "",
			Command:         []string{"zsh", "-l"},
			PrincipalRef:    "gul-session:tui_operator_12345678",
			ClientSessionID: "cs_tui_operator_01",
			Origin:          "local",
			IssuedAt:        nowUnix,
			ExpiresAt:       nowUnix + 120,
			Nonce:           "nonce_tui_create_0123456789abc",
		})
		Expect(err).NotTo(HaveOccurred())

		createPayload := fmt.Sprintf(
			`{"session_id":"tui:rk-aquarium","workspace_id":"tui:rk-aquarium:w1","target_pane_id":"tui:rk-aquarium:w1:p1","mode":"split-right","name":"worker-2","command":["zsh","-l"],"stepup_token":%q}`,
			createTok,
		)
		createResp, err := client.Post("http://localhost/api/v1/panes", "application/json", strings.NewReader(createPayload))
		Expect(err).NotTo(HaveOccurred())
		var createBuf bytes.Buffer
		_, _ = createBuf.ReadFrom(createResp.Body)
		_ = createResp.Body.Close()
		Expect(createResp.StatusCode).To(Equal(http.StatusOK), createBuf.String())
		Expect(createBuf.String()).To(ContainSubstring(`"pane_id":"tui:rk-aquarium:w1:p2"`))

		// Replaying the consumed nonce must fail closed with 403 STEPUP_REQUIRED.
		replayResp, err := client.Post("http://localhost/api/v1/panes", "application/json", strings.NewReader(createPayload))
		Expect(err).NotTo(HaveOccurred())
		_ = replayResp.Body.Close()
		Expect(replayResp.StatusCode).To(Equal(http.StatusForbidden))

		afterCreateRaw, err := os.ReadFile(herdrStateFile)
		Expect(err).NotTo(HaveOccurred())
		var afterCreate struct {
			Creates []struct {
				NoFocus            bool   `json:"no_focus"`
				Kind               string `json:"kind"`
				HadAquariumContext bool   `json:"had_aquarium_context"`
			} `json:"creates"`
		}
		Expect(json.Unmarshal(afterCreateRaw, &afterCreate)).To(Succeed())
		Expect(afterCreate.Creates).To(HaveLen(1))
		Expect(afterCreate.Creates[0].Kind).To(Equal("pane-split"))
		Expect(afterCreate.Creates[0].NoFocus).To(BeTrue())
		Expect(afterCreate.Creates[0].HadAquariumContext).To(BeFalse())

		cancel()
		Expect(<-errCh).NotTo(HaveOccurred())
	})
})
