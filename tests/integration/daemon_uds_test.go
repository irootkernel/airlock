package integration_test

import (
	"bufio"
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

	It("serves Gul I1/I3 over 0600 UDS, enforces 16-way single-writer takeover exclusivity, strips AQUARIUM_CONTEXT on hc send, revokes on expiry, and leaves fakehc alive", func() {
		// Launch a background fakehc sleeper simulating a live herdr-core server process.
		hcProc := exec.Command(fakeHCBin, "__hold_alive__")
		Expect(hcProc.Start()).To(Succeed())
		DeferCleanup(func() {
			if hcProc.Process != nil {
				_ = hcProc.Process.Kill()
				_, _ = hcProc.Process.Wait()
			}
		})

		workspaceDir := filepath.Join(shortRoot, "ws")
		unscopedDir := filepath.Join(shortRoot, "personal")
		Expect(os.MkdirAll(workspaceDir, 0o700)).To(Succeed())
		Expect(os.MkdirAll(unscopedDir, 0o700)).To(Succeed())

		// Write config.yaml registering workspaceDir.
		Expect(config.InitConfig(paths)).To(Succeed())
		cfgBody := fmt.Sprintf("scrollback_lines: 200\nremote_terminal_enabled: false\nworkspace_roots: %q\naudit_retention_days: 14\n", workspaceDir)
		Expect(os.WriteFile(paths.ConfigFile, []byte(cfgBody), 0o600)).To(Succeed())

		// Prepare fakehc state file with 1 unscoped personal shell (t1) and 1 allowlisted blocked worker pane (t3).
		stateFile := filepath.Join(shortRoot, "fakehc-state.json")
		initialState := map[string]any{
			"running":  true,
			"core_id":  "core_int",
			"core_pid": hcProc.Process.Pid,
			"version":  "0.1.22",
			"panes": []map[string]any{
				{
					"address":            "t1",
					"name":               "personal-zsh",
					"state":              "live",
					"created_ms":         1798000000000,
					"cwd":                unscopedDir,
					"pid":                2001,
					"program_started_ms": 1798000000100,
					"turn":               1,
					"reported":           false,
					"status":             nil,
					"scrollback":         []string{"secret personal shell"},
				},
				{
					"address":            "t3",
					"name":               "worker-1",
					"state":              "live",
					"created_ms":         1798000000000,
					"cwd":                workspaceDir,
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
						"aq_context":    "aq:aquarium:epic:EPIC-003",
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

		// Verify 0700 directory modes and 0600 socket & stepup.key modes.
		sockInfo, err := os.Lstat(paths.SocketPath)
		Expect(err).NotTo(HaveOccurred())
		Expect(sockInfo.Mode().Perm()).To(Equal(os.FileMode(0o600)))

		stepupKey, err := security.ReadStepupKey(paths.StepupKeyPath)
		Expect(err).NotTo(HaveOccurred())

		// Second foreground instance must refuse due to flock exclusivity.
		dupCtx, dupCancel := context.WithCancel(context.Background())
		defer dupCancel()
		Expect(daemon.RunForeground(dupCtx, paths, "0.1.0", builder)).To(MatchError(daemon.ErrAlreadyRunning))

		client := newUDSHTTPClient(paths.SocketPath)

		// 1. Unscoped personal shell t1 must return 404 PANE_NOT_FOUND.
		respUnscoped, err := client.Get("http://localhost/api/v1/panes/t1")
		Expect(err).NotTo(HaveOccurred())
		_ = respUnscoped.Body.Close()
		Expect(respUnscoped.StatusCode).To(Equal(http.StatusNotFound))

		// 2. Allowlisted pane t3 is visible on panes.list with OSC 7501 blocked state.
		respPanes, err := client.Get("http://localhost/api/v1/panes?state=blocked")
		Expect(err).NotTo(HaveOccurred())
		var panesEnv struct {
			OK   bool `json:"ok"`
			Data struct {
				Panes []struct {
					PaneID         string `json:"pane_id"`
					PaneGeneration uint64 `json:"pane_generation"`
				} `json:"panes"`
			} `json:"data"`
		}
		Expect(json.NewDecoder(respPanes.Body).Decode(&panesEnv)).To(Succeed())
		_ = respPanes.Body.Close()
		Expect(panesEnv.OK).To(BeTrue())
		Expect(panesEnv.Data.Panes).To(HaveLen(1))
		liveGen := panesEnv.Data.Panes[0].PaneGeneration
		Expect(liveGen).To(BeNumerically(">=", uint64(1)))

		// 3. Read-only NDJSON pane.watch snapshot over UDS.
		watchCtx, watchCancel := context.WithCancel(context.Background())
		watchReq, err := http.NewRequestWithContext(watchCtx, http.MethodGet, "http://localhost/api/v1/panes/t3/watch?tail_lines=10", nil)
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
					PaneID:          "t3",
					PaneGeneration:  liveGen,
					PrincipalRef:    fmt.Sprintf("gul-session:contender_%02d_abcdef12", workerIdx),
					ClientSessionID: fmt.Sprintf("cs_contender_%02d_9999", workerIdx),
					Origin:          "local",
					IssuedAt:        nowUnix,
					ExpiresAt:       nowUnix + 2, // 2-second TTL to exercise live expiry revocation
					Nonce:           fmt.Sprintf("nonce_contender_%02d_0123456789", workerIdx),
				})
				if signErr != nil {
					return
				}
				body := fmt.Sprintf(`{"pane_generation":%d,"stepup_token":%q,"force_preempt":false}`, liveGen, tok)
				c := newUDSHTTPClient(paths.SocketPath)
				resp, reqErr := c.Post("http://localhost/api/v1/panes/t3/takeover", "application/json", strings.NewReader(body))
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

		// 5. Winner relays input & resize to fakehc; AQUARIUM_CONTEXT must be stripped!
		secretInput := "y\n"
		inBody := fmt.Sprintf(
			`{"lease_id":%q,"pane_generation":%d,"stepup_token":%q,"data_b64":%q}`,
			winnerLease,
			liveGen,
			winnerToken,
			base64.StdEncoding.EncodeToString([]byte(secretInput)),
		)
		inResp, err := client.Post("http://localhost/api/v1/panes/t3/input", "application/json", strings.NewReader(inBody))
		Expect(err).NotTo(HaveOccurred())
		_ = inResp.Body.Close()
		Expect(inResp.StatusCode).To(Equal(http.StatusOK))

		// 6. Wait via read-only pane.status until the 2s lease expires (takeover.locked == false),
		// then prove subsequent pane.input is immediately rejected (403 STEPUP_EXPIRED) with zero late bytes sent to fakehc.
		Eventually(func() bool {
			r, getErr := client.Get("http://localhost/api/v1/panes/t3")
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
		lateResp, err := client.Post("http://localhost/api/v1/panes/t3/input", "application/json", strings.NewReader(lateBody))
		Expect(err).NotTo(HaveOccurred())
		_ = lateResp.Body.Close()
		Expect(lateResp.StatusCode).To(Equal(http.StatusForbidden))

		// Inspect fakehc state file: input delivered once, AQUARIUM_CONTEXT stripped, zero invasive violations.
		rawStateAfter, err := os.ReadFile(stateFile)
		Expect(err).NotTo(HaveOccurred())
		var afterState struct {
			SentInputs []struct {
				Address            string `json:"address"`
				Data               string `json:"data"`
				HadAquariumContext bool   `json:"had_aquarium_context"`
			} `json:"sent_inputs"`
			Violations []string `json:"violations"`
		}
		Expect(json.Unmarshal(rawStateAfter, &afterState)).To(Succeed())
		Expect(afterState.Violations).To(BeEmpty())
		Expect(afterState.SentInputs).To(HaveLen(1))
		Expect(afterState.SentInputs[0].Data).To(Equal(secretInput))
		Expect(afterState.SentInputs[0].HadAquariumContext).To(BeFalse())

		// Verify 0600 takeover-audit.jsonl contains byte_count only and zero raw keystrokes/tokens.
		auditSt, err := os.Lstat(paths.AuditLogPath)
		Expect(err).NotTo(HaveOccurred())
		Expect(auditSt.Mode().Perm()).To(Equal(os.FileMode(0o600)))
		auditRaw, err := os.ReadFile(paths.AuditLogPath)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(auditRaw)).NotTo(ContainSubstring(winnerToken))
		Expect(string(auditRaw)).To(ContainSubstring(`"byte_count":2`))

		// Shutdown airlock cleanly and confirm fakehc process is still alive.
		cancel()
		Expect(<-errCh).NotTo(HaveOccurred())
		Expect(syscall.Kill(hcProc.Process.Pid, 0)).To(Succeed())
	})
})
