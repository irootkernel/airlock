package integration_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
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

func doUDSJSON(client *http.Client, method, rawURL string, headers map[string]string, body string) (int, []byte) {
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, rawURL, r)
	Expect(err).NotTo(HaveOccurred())
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	Expect(err).NotTo(HaveOccurred())
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	Expect(err).NotTo(HaveOccurred())
	return resp.StatusCode, raw
}

func startFakeHCSession(xdgState, sessionName string, initial map[string]any) (string, string, int) {
	sessDir := filepath.Join(xdgState, "herdr-core", sessionName)
	Expect(os.MkdirAll(sessDir, 0o700)).To(Succeed())
	sockPath := filepath.Join(sessDir, sessionName+".sock")
	Expect(len(sockPath)).To(BeNumerically("<=", config.MaxSocketPathBytes))
	stateFile := filepath.Join(sessDir, "fakehc-state.json")
	if initial != nil {
		raw, err := json.Marshal(initial)
		Expect(err).NotTo(HaveOccurred())
		Expect(os.WriteFile(stateFile, append(raw, '\n'), 0o600)).To(Succeed())
	}

	cmd := exec.Command(fakeHCBin, "server", "start", "--json")
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"XDG_STATE_HOME=" + xdgState,
		"HC_SESSION=" + sessionName,
	}
	out, err := cmd.CombinedOutput()
	Expect(err).NotTo(HaveOccurred(), "fakehc server start %s failed: %s", sessionName, string(out))
	var st struct {
		Core struct {
			PID int `json:"pid"`
		} `json:"core"`
	}
	Expect(json.Unmarshal(out, &st)).To(Succeed())
	return stateFile, sockPath, st.Core.PID
}

func stopFakeHCSession(xdgState, sessionName string) {
	cmd := exec.Command(fakeHCBin, "server", "stop", "--json")
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"XDG_STATE_HOME=" + xdgState,
		"HC_SESSION=" + sessionName,
	}
	_ = cmd.Run()
}

type fakeEnvCheck struct {
	Args               []string `json:"args"`
	HCSession          string   `json:"hc_session"`
	HadAquariumContext bool     `json:"had_aquarium_context"`
	HadHCSocket        bool     `json:"had_hc_socket"`
	HadHCTerminal      bool     `json:"had_hc_terminal"`
	HadHerdrEnv        bool     `json:"had_herdr_env"`
}

var _ = Describe("Multi-session herdr-core UDS daemon lifecycle, Tether interop, and step-up security", func() {
	var (
		shortRoot string
		xdgState  string
		paths     config.Paths
	)

	BeforeEach(func() {
		var err error
		shortRoot, err = os.MkdirTemp("/tmp", "al-u-*")
		Expect(err).NotTo(HaveOccurred())
		xdgState = filepath.Join(shortRoot, "s")
		Expect(os.MkdirAll(xdgState, 0o700)).To(Succeed())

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
		if xdgState != "" {
			for _, name := range []string{"default", "ops", "beta"} {
				stopFakeHCSession(xdgState, name)
			}
		}
		if shortRoot != "" {
			_ = os.RemoveAll(shortRoot)
		}
	})

	It("serves multi-session herdr-core over 0600 UDS, scrubs env, enforces Tether strict 4-field envelope, protects default, races 16-way takeover, and leaves fakehc alive", func() {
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

		// Start real AF_UNIX JSON-RPC 2.0 fakehc server for "default" with 2 panes.
		defaultStateFile, _, defaultPID := startFakeHCSession(xdgState, "default", map[string]any{
			"running": false,
			"core_id": "core_default",
			"version": "0.1.23",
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
					"name":               "c-worker-01",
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
						"herdr.space":   "sp-aq",
						"herdr.tab":     "tab-1",
						"aq_context":    "aq:aquarium:epic:EPIC-008",
					},
					"scrollback": []string{"step 1", "allow tool? [y/n]"},
				},
			},
		})
		Expect(defaultPID).To(BeNumerically(">", 0))

		// Create a stopped non-default session directory "beta" (no running server).
		betaDir := filepath.Join(xdgState, "herdr-core", "beta")
		Expect(os.MkdirAll(betaDir, 0o700)).To(Succeed())
		betaSock := filepath.Join(betaDir, "beta.sock")

		// Pollute daemon environment to assert airlock scrubs AQUARIUM_CONTEXT, HC_SOCKET, HC_TERMINAL_*, and HERDR_*.
		// Also strip any inherited FAKE_HC_STATE_* overrides to guarantee XDG_STATE_HOME isolation (ADR-0008).
		filteredEnv := make([]string, 0, len(os.Environ())+7)
		for _, kv := range os.Environ() {
			if strings.HasPrefix(kv, "FAKE_HC_STATE_DIR=") || strings.HasPrefix(kv, "FAKE_HC_STATE_FILE=") {
				continue
			}
			filteredEnv = append(filteredEnv, kv)
		}
		envSlice := append(
			filteredEnv,
			"AIRLOCK_HOME="+paths.Home,
			"XDG_STATE_HOME="+xdgState,
			"AIRLOCK_HC_BIN="+fakeHCBin,
			`AQUARIUM_CONTEXT={"v":1,"refs":["aq:aquarium:epic:EPIC-999"]}`,
			"HC_SOCKET=/tmp/poison-hc.sock",
			"HC_TERMINAL_ID=poison-term",
			"HERDR_SESSION=poison-herdr",
		)
		getenv := func(k string) string {
			switch k {
			case "AIRLOCK_HOME":
				return paths.Home
			case "XDG_STATE_HOME":
				return xdgState
			case "AIRLOCK_HC_BIN":
				return fakeHCBin
			case "HC_SOCKET":
				return "/tmp/poison-hc.sock"
			case "HC_TERMINAL_ID":
				return "poison-term"
			case "HERDR_SESSION":
				return "poison-herdr"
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

		// 1. Multi-session GET /api/v1/sessions lists default (running, non-deletable) and beta (stopped, deletable) without auto-starting beta.
		code, rawSessions := doUDSJSON(client, http.MethodGet, "http://localhost/api/v1/sessions", nil, "")
		Expect(code).To(Equal(http.StatusOK))
		var sessEnv struct {
			OK   bool `json:"ok"`
			Data struct {
				Sessions []struct {
					SessionID   string `json:"session_id"`
					SessionName string `json:"session_name"`
					State       string `json:"state"`
					IsDefault   bool   `json:"is_default"`
					Deletable   bool   `json:"deletable"`
				} `json:"sessions"`
			} `json:"data"`
		}
		Expect(json.Unmarshal(rawSessions, &sessEnv)).To(Succeed())
		Expect(sessEnv.OK).To(BeTrue())
		Expect(sessEnv.Data.Sessions).To(HaveLen(2))
		Expect(sessEnv.Data.Sessions[0].SessionID).To(Equal("core:default"))
		Expect(sessEnv.Data.Sessions[0].State).To(Equal("running"))
		Expect(sessEnv.Data.Sessions[0].IsDefault).To(BeTrue())
		Expect(sessEnv.Data.Sessions[0].Deletable).To(BeFalse())
		Expect(sessEnv.Data.Sessions[1].SessionID).To(Equal("core:beta"))
		Expect(sessEnv.Data.Sessions[1].State).To(Equal("stopped"))
		Expect(sessEnv.Data.Sessions[1].IsDefault).To(BeFalse())
		Expect(sessEnv.Data.Sessions[1].Deletable).To(BeTrue())
		_, betaSockErr := os.Lstat(betaSock)
		Expect(os.IsNotExist(betaSockErr)).To(BeTrue())

		// 2. pane.create on stopped session beta fails with 409 SESSION_STOPPED.
		nowUnix := time.Now().Unix()
		betaCreateTok, err := security.SignCreateToken(stepupKey, security.CreateStepupClaims{
			V:               1,
			Operation:       security.OperationPaneCreate,
			SessionID:       "core:beta",
			WorkspaceID:     "",
			TargetPaneID:    "",
			Mode:            "background",
			Cwd:             activeDir,
			Command:         []string{},
			PrincipalRef:    "gul-session:creator_beta_01234567",
			ClientSessionID: "cs_creator_beta_01",
			Origin:          "local",
			IssuedAt:        nowUnix,
			ExpiresAt:       nowUnix + 60,
			Nonce:           "nonce_beta_stopped_create_012345",
		})
		Expect(err).NotTo(HaveOccurred())
		code, rawBetaCreate := doUDSJSON(client, http.MethodPost, "http://localhost/api/v1/panes", nil, fmt.Sprintf(
			`{"session_id":"core:beta","mode":"background","cwd":%q,"command":[],"stepup_token":%q}`,
			activeDir, betaCreateTok,
		))
		Expect(code).To(Equal(http.StatusConflict), string(rawBetaCreate))
		var betaCreateErr struct {
			OK    bool `json:"ok"`
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		Expect(json.Unmarshal(rawBetaCreate, &betaCreateErr)).To(Succeed())
		Expect(betaCreateErr.OK).To(BeFalse())
		Expect(betaCreateErr.Error.Code).To(Equal("SESSION_STOPPED"))

		// 3. POST /api/v1/sessions creates/starts "ops", verifies AF_UNIX socket ready, scrubs env, rejects duplicate (409), and logs session_created.
		opsCreateTok, err := security.SignSessionCreateToken(stepupKey, security.SessionCreateStepupClaims{
			V:               1,
			Operation:       security.OperationSessionCreate,
			SessionName:     "ops",
			PrincipalRef:    "gul-session:operator_ops_01234567",
			ClientSessionID: "cs_operator_ops_01",
			Origin:          "local",
			IssuedAt:        nowUnix,
			ExpiresAt:       nowUnix + 60,
			Nonce:           "nonce_ops_session_create_012345",
		})
		Expect(err).NotTo(HaveOccurred())
		code, rawOps := doUDSJSON(client, http.MethodPost, "http://localhost/api/v1/sessions", nil, fmt.Sprintf(
			`{"session_name":"ops","stepup_token":%q}`, opsCreateTok,
		))
		Expect(code).To(Equal(http.StatusOK), string(rawOps))
		var opsEnv struct {
			OK   bool `json:"ok"`
			Data struct {
				Session struct {
					SessionID  string `json:"session_id"`
					State      string `json:"state"`
					PID        int    `json:"pid"`
					SocketPath string `json:"socket_path"`
				} `json:"session"`
			} `json:"data"`
		}
		Expect(json.Unmarshal(rawOps, &opsEnv)).To(Succeed())
		Expect(opsEnv.Data.Session.SessionID).To(Equal("core:ops"))
		Expect(opsEnv.Data.Session.State).To(Equal("running"))
		Expect(opsEnv.Data.Session.PID).To(BeNumerically(">", 0))
		opsSockPath := filepath.Join(xdgState, "herdr-core", "ops", "ops.sock")
		opsStateFile := filepath.Join(xdgState, "herdr-core", "ops", "fakehc-state.json")
		_, opsSockErr := os.Lstat(opsSockPath)
		Expect(opsSockErr).NotTo(HaveOccurred())

		// Duplicate create returns 409 SESSION_ALREADY_RUNNING.
		dupOpsTok, err := security.SignSessionCreateToken(stepupKey, security.SessionCreateStepupClaims{
			V:               1,
			Operation:       security.OperationSessionCreate,
			SessionName:     "ops",
			PrincipalRef:    "gul-session:operator_ops_01234567",
			ClientSessionID: "cs_operator_ops_01",
			Origin:          "local",
			IssuedAt:        nowUnix,
			ExpiresAt:       nowUnix + 60,
			Nonce:           "nonce_ops_session_dup_012345678",
		})
		Expect(err).NotTo(HaveOccurred())
		code, rawDup := doUDSJSON(client, http.MethodPost, "http://localhost/api/v1/sessions", nil, fmt.Sprintf(
			`{"session_name":"ops","stepup_token":%q}`, dupOpsTok,
		))
		Expect(code).To(Equal(http.StatusConflict))
		Expect(string(rawDup)).To(ContainSubstring("SESSION_ALREADY_RUNNING"))

		// 4. Create a pane inside non-default session "ops" and verify agent metadata projection, watch, takeover, input, resize 422, and Tether interop.
		opsPaneTok, err := security.SignCreateToken(stepupKey, security.CreateStepupClaims{
			V:               1,
			Operation:       security.OperationPaneCreate,
			SessionID:       "core:ops",
			WorkspaceID:     "",
			TargetPaneID:    "",
			Mode:            "background",
			Cwd:             activeDir,
			Command:         []string{"sh", "-c", "echo ready"},
			PrincipalRef:    "gul-session:operator_ops_01234567",
			ClientSessionID: "cs_operator_ops_01",
			Origin:          "local",
			IssuedAt:        nowUnix,
			ExpiresAt:       nowUnix + 60,
			Nonce:           "nonce_ops_pane_create_012345678",
		})
		Expect(err).NotTo(HaveOccurred())
		code, rawCreatedPane := doUDSJSON(client, http.MethodPost, "http://localhost/api/v1/panes", nil, fmt.Sprintf(
			`{"session_id":"core:ops","mode":"background","cwd":%q,"name":"c-ops-01","command":["sh","-c","echo ready"],"stepup_token":%q}`,
			activeDir, opsPaneTok,
		))
		Expect(code).To(Equal(http.StatusOK), string(rawCreatedPane))
		var createdPaneEnv struct {
			Data struct {
				Pane struct {
					PaneID         string `json:"pane_id"`
					PaneGeneration uint64 `json:"pane_generation"`
					DisplayName    string `json:"display_name"`
					AgentPane      bool   `json:"agent_pane"`
				} `json:"pane"`
			} `json:"data"`
		}
		Expect(json.Unmarshal(rawCreatedPane, &createdPaneEnv)).To(Succeed())
		opsPaneID := createdPaneEnv.Data.Pane.PaneID
		opsPaneGen := createdPaneEnv.Data.Pane.PaneGeneration
		Expect(opsPaneID).To(HavePrefix("core:ops:"))
		Expect(createdPaneEnv.Data.Pane.DisplayName).To(Equal("[C] ops-01"))
		Expect(createdPaneEnv.Data.Pane.AgentPane).To(BeTrue())

		// Verify default session blocked pane projection ([C] worker-01, agent_pane=true, herdr.space/herdr.tab, foreground.cwd).
		code, rawBlocked := doUDSJSON(client, http.MethodGet, "http://localhost/api/v1/panes?state=blocked", nil, "")
		Expect(code).To(Equal(http.StatusOK))
		var blockedEnv struct {
			OK   bool `json:"ok"`
			Data struct {
				Panes []struct {
					PaneID         string `json:"pane_id"`
					Cwd            string `json:"cwd"`
					DisplayName    string `json:"display_name"`
					AgentPane      bool   `json:"agent_pane"`
					HerdrSpace     string `json:"herdr_space"`
					HerdrTab       string `json:"herdr_tab"`
					PaneGeneration uint64 `json:"pane_generation"`
				} `json:"panes"`
			} `json:"data"`
		}
		Expect(json.Unmarshal(rawBlocked, &blockedEnv)).To(Succeed())
		Expect(blockedEnv.Data.Panes).To(HaveLen(1))
		Expect(blockedEnv.Data.Panes[0].PaneID).To(Equal("core:default:t3"))
		Expect(blockedEnv.Data.Panes[0].Cwd).To(Equal(activeDir))
		Expect(blockedEnv.Data.Panes[0].DisplayName).To(Equal("[C] worker-01"))
		Expect(blockedEnv.Data.Panes[0].AgentPane).To(BeTrue())
		Expect(blockedEnv.Data.Panes[0].HerdrSpace).To(Equal("sp-aq"))
		Expect(blockedEnv.Data.Panes[0].HerdrTab).To(Equal("tab-1"))

		// Watch non-default ops pane.
		watchCtx, watchCancel := context.WithCancel(context.Background())
		watchReq, err := http.NewRequestWithContext(watchCtx, http.MethodGet, "http://localhost/api/v1/panes/"+opsPaneID+"/watch?tail_lines=10", nil)
		Expect(err).NotTo(HaveOccurred())
		watchResp, err := client.Do(watchReq)
		Expect(err).NotTo(HaveOccurred())
		scanner := bufio.NewScanner(watchResp.Body)
		Expect(scanner.Scan()).To(BeTrue())
		Expect(scanner.Text()).To(ContainSubstring(`"type":"snapshot"`))
		watchCancel()
		_ = watchResp.Body.Close()

		// Takeover on ops pane + input (hc send --force + hc keys) + resize 422.
		opsTakeoverTok, err := security.SignToken(stepupKey, security.StepupClaims{
			V:               1,
			PaneID:          opsPaneID,
			PaneGeneration:  opsPaneGen,
			PrincipalRef:    "gul-session:operator_ops_01234567",
			ClientSessionID: "cs_operator_ops_01",
			Origin:          "local",
			IssuedAt:        nowUnix,
			ExpiresAt:       nowUnix + 60,
			Nonce:           "nonce_ops_takeover_0123456789ab",
		})
		Expect(err).NotTo(HaveOccurred())
		code, rawOpsLease := doUDSJSON(client, http.MethodPost, "http://localhost/api/v1/panes/"+opsPaneID+"/takeover", nil, fmt.Sprintf(
			`{"pane_generation":%d,"stepup_token":%q,"force_preempt":false}`, opsPaneGen, opsTakeoverTok,
		))
		Expect(code).To(Equal(http.StatusOK), string(rawOpsLease))
		var opsLeaseEnv struct {
			Data struct {
				LeaseID string `json:"lease_id"`
			} `json:"data"`
		}
		Expect(json.Unmarshal(rawOpsLease, &opsLeaseEnv)).To(Succeed())
		opsLeaseID := opsLeaseEnv.Data.LeaseID

		for _, payload := range []string{"ok\n", "\x1b[A"} {
			code, _ = doUDSJSON(client, http.MethodPost, "http://localhost/api/v1/panes/"+opsPaneID+"/input", nil, fmt.Sprintf(
				`{"lease_id":%q,"pane_generation":%d,"stepup_token":%q,"data_b64":%q}`,
				opsLeaseID, opsPaneGen, opsTakeoverTok, base64.StdEncoding.EncodeToString([]byte(payload)),
			))
			Expect(code).To(Equal(http.StatusOK))
		}
		code, _ = doUDSJSON(client, http.MethodPost, "http://localhost/api/v1/panes/"+opsPaneID+"/resize", nil, fmt.Sprintf(
			`{"lease_id":%q,"pane_generation":%d,"stepup_token":%q,"cols":120,"rows":40}`,
			opsLeaseID, opsPaneGen, opsTakeoverTok,
		))
		Expect(code).To(Equal(http.StatusUnprocessableEntity))

		// 5. MANDATORY Tether Interop Test: URL-encoded %3A with ZERO Aquarium-* headers must return strict closed 4-field airlock.envelope/v1.
		encodedOpsPaneID := strings.ReplaceAll(opsPaneID, ":", "%3A")
		tetherCode, rawTether := doUDSJSON(client, http.MethodGet, "http://localhost/api/v1/panes/"+encodedOpsPaneID, nil, "")
		Expect(tetherCode).To(Equal(http.StatusOK), string(rawTether))
		var topObj map[string]json.RawMessage
		Expect(json.Unmarshal(rawTether, &topObj)).To(Succeed())
		Expect(topObj).To(HaveLen(4))
		Expect(topObj).To(HaveKey("schema"))
		Expect(topObj).To(HaveKey("ok"))
		Expect(topObj).To(HaveKey("data"))
		Expect(topObj).To(HaveKey("request_id"))
		Expect(topObj).NotTo(HaveKey("takeover"))
		var tetherEnv struct {
			Schema string `json:"schema"`
			OK     bool   `json:"ok"`
			Data   struct {
				Pane struct {
					Takeover struct {
						Locked bool `json:"locked"`
					} `json:"takeover"`
				} `json:"pane"`
			} `json:"data"`
		}
		Expect(json.Unmarshal(rawTether, &tetherEnv)).To(Succeed())
		Expect(tetherEnv.Schema).To(Equal("airlock.envelope/v1"))
		Expect(tetherEnv.OK).To(BeTrue())
		Expect(tetherEnv.Data.Pane.Takeover.Locked).To(BeTrue())

		// 6. DELETE /api/v1/sessions/{session_id} tests:
		// 6a. Unconditional default protection (403 DEFAULT_SESSION_PROTECTED) even with Aquarium-Origin: remote and force: true.
		for _, target := range []string{"default", "core:default", "default.sock"} {
			esc := strings.ReplaceAll(target, ":", "%3A")
			delCode, delRaw := doUDSJSON(
				client,
				http.MethodDelete,
				"http://localhost/api/v1/sessions/"+esc,
				map[string]string{"Aquarium-Origin": "remote"},
				`{"mode":"purge","force":true}`,
			)
			Expect(delCode).To(Equal(http.StatusForbidden), target)
			Expect(string(delRaw)).To(ContainSubstring("DEFAULT_SESSION_PROTECTED"))
		}

		// 6b. 409 SESSION_NOT_EMPTY when ops has live pane and force == false.
		delNonEmptyTok, err := security.SignSessionDeleteToken(stepupKey, security.SessionDeleteStepupClaims{
			V:               1,
			Operation:       security.OperationSessionDelete,
			SessionID:       "core:ops",
			Mode:            "park",
			Force:           false,
			PrincipalRef:    "gul-session:operator_ops_01234567",
			ClientSessionID: "cs_operator_ops_01",
			Origin:          "local",
			IssuedAt:        nowUnix,
			ExpiresAt:       nowUnix + 60,
			Nonce:           "nonce_ops_del_nonempty_01234567",
		})
		Expect(err).NotTo(HaveOccurred())
		code, rawNE := doUDSJSON(client, http.MethodDelete, "http://localhost/api/v1/sessions/core%3Aops", nil, fmt.Sprintf(
			`{"mode":"park","force":false,"stepup_token":%q}`, delNonEmptyTok,
		))
		Expect(code).To(Equal(http.StatusConflict))
		Expect(string(rawNE)).To(ContainSubstring("SESSION_NOT_EMPTY"))

		// 6c. park stops ops and preserves its directory.
		delParkTok, err := security.SignSessionDeleteToken(stepupKey, security.SessionDeleteStepupClaims{
			V:               1,
			Operation:       security.OperationSessionDelete,
			SessionID:       "core:ops",
			Mode:            "park",
			Force:           true,
			PrincipalRef:    "gul-session:operator_ops_01234567",
			ClientSessionID: "cs_operator_ops_01",
			Origin:          "local",
			IssuedAt:        nowUnix,
			ExpiresAt:       nowUnix + 60,
			Nonce:           "nonce_ops_del_park_0123456789ab",
		})
		Expect(err).NotTo(HaveOccurred())
		code, rawPark := doUDSJSON(client, http.MethodDelete, "http://localhost/api/v1/sessions/core%3Aops", nil, fmt.Sprintf(
			`{"mode":"park","force":true,"stepup_token":%q}`, delParkTok,
		))
		Expect(code).To(Equal(http.StatusOK), string(rawPark))
		_, opsDirAfterParkErr := os.Lstat(filepath.Join(xdgState, "herdr-core", "ops"))
		Expect(opsDirAfterParkErr).NotTo(HaveOccurred())

		// Verify ops fakehc env scrub before purge deletes the ops dir.
		opsRawAfter, err := os.ReadFile(opsStateFile)
		Expect(err).NotTo(HaveOccurred())
		var opsStateAfter struct {
			EnvChecks  []fakeEnvCheck `json:"env_checks"`
			SentInputs []struct {
				Method             string   `json:"method"`
				Force              bool     `json:"force"`
				Data               string   `json:"data"`
				Keys               []string `json:"keys"`
				HadAquariumContext bool     `json:"had_aquarium_context"`
				HadHCSocket        bool     `json:"had_hc_socket"`
				HadHCTerminal      bool     `json:"had_hc_terminal"`
				HadHerdrEnv        bool     `json:"had_herdr_env"`
			} `json:"sent_inputs"`
			Runs []struct {
				Background         bool `json:"bg"`
				OutliveParent      bool `json:"outlive_parent"`
				NoParent           bool `json:"no_parent"`
				HadAquariumContext bool `json:"had_aquarium_context"`
				HadHCSocket        bool `json:"had_hc_socket"`
				HadHCTerminal      bool `json:"had_hc_terminal"`
				HadHerdrEnv        bool `json:"had_herdr_env"`
			} `json:"runs"`
			Violations []string `json:"violations"`
		}
		Expect(json.Unmarshal(opsRawAfter, &opsStateAfter)).To(Succeed())
		Expect(opsStateAfter.Violations).To(BeEmpty())
		Expect(opsStateAfter.EnvChecks).NotTo(BeEmpty())
		for _, ec := range opsStateAfter.EnvChecks {
			Expect(ec.HadAquariumContext).To(BeFalse())
			Expect(ec.HadHCSocket).To(BeFalse())
			Expect(ec.HadHCTerminal).To(BeFalse())
			Expect(ec.HadHerdrEnv).To(BeFalse())
		}
		Expect(opsStateAfter.Runs).To(HaveLen(1))
		Expect(opsStateAfter.Runs[0].Background).To(BeTrue())
		Expect(opsStateAfter.Runs[0].OutliveParent).To(BeTrue())
		Expect(opsStateAfter.Runs[0].NoParent).To(BeTrue())
		Expect(opsStateAfter.SentInputs).To(HaveLen(2))
		Expect(opsStateAfter.SentInputs[0].Method).To(Equal("send"))
		Expect(opsStateAfter.SentInputs[0].Force).To(BeTrue())
		Expect(opsStateAfter.SentInputs[1].Method).To(Equal("keys"))
		Expect(opsStateAfter.SentInputs[1].Keys).To(Equal([]string{"up"}))

		// 6d. purge removes ONLY ops directory while leaving default alive.
		delPurgeTok, err := security.SignSessionDeleteToken(stepupKey, security.SessionDeleteStepupClaims{
			V:               1,
			Operation:       security.OperationSessionDelete,
			SessionID:       "core:ops",
			Mode:            "purge",
			Force:           false,
			PrincipalRef:    "gul-session:operator_ops_01234567",
			ClientSessionID: "cs_operator_ops_01",
			Origin:          "local",
			IssuedAt:        nowUnix,
			ExpiresAt:       nowUnix + 60,
			Nonce:           "nonce_ops_del_purge_0123456789a",
		})
		Expect(err).NotTo(HaveOccurred())
		code, rawPurge := doUDSJSON(client, http.MethodDelete, "http://localhost/api/v1/sessions/core%3Aops", nil, fmt.Sprintf(
			`{"mode":"purge","force":false,"stepup_token":%q}`, delPurgeTok,
		))
		Expect(code).To(Equal(http.StatusOK), string(rawPurge))
		_, opsDirAfterPurgeErr := os.Lstat(filepath.Join(xdgState, "herdr-core", "ops"))
		Expect(os.IsNotExist(opsDirAfterPurgeErr)).To(BeTrue())
		Expect(syscall.Kill(defaultPID, 0)).To(Succeed())

		// 7. 16-client concurrent takeover race on core:default:t3, expiry revocation, and redacted 0600 audit log.
		liveGen := blockedEnv.Data.Panes[0].PaneGeneration
		const contenders = 16
		var (
			wg           sync.WaitGroup
			wins         atomic.Int32
			lockedErrors atomic.Int32
			winnerMu     sync.Mutex
			winnerLease  string
			winnerToken  string
		)
		raceNow := time.Now().Unix()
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
					IssuedAt:        raceNow,
					ExpiresAt:       raceNow + 2,
					Nonce:           fmt.Sprintf("nonce_contender_%02d_0123456789", workerIdx),
				})
				if signErr != nil {
					return
				}
				body := fmt.Sprintf(`{"pane_generation":%d,"stepup_token":%q,"force_preempt":false}`, liveGen, tok)
				c := newUDSHTTPClient(paths.SocketPath)
				resp, reqErr := c.Post("http://localhost/api/v1/panes/core:default:t3/takeover", "application/json", bytes.NewBufferString(body))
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

		for _, payload := range []string{"y\n", "\x1b[B"} {
			code, _ = doUDSJSON(client, http.MethodPost, "http://localhost/api/v1/panes/core:default:t3/input", nil, fmt.Sprintf(
				`{"lease_id":%q,"pane_generation":%d,"stepup_token":%q,"data_b64":%q}`,
				winnerLease, liveGen, winnerToken, base64.StdEncoding.EncodeToString([]byte(payload)),
			))
			Expect(code).To(Equal(http.StatusOK))
		}

		// Wait until 2s lease expires (takeover.locked == false), then confirm 403 STEPUP_EXPIRED.
		Eventually(func() bool {
			c, raw := doUDSJSON(client, http.MethodGet, "http://localhost/api/v1/panes/core%3Adefault%3At3", nil, "")
			if c != http.StatusOK {
				return true
			}
			var stEnv struct {
				Data struct {
					Pane struct {
						Takeover struct {
							Locked bool `json:"locked"`
						} `json:"takeover"`
					} `json:"pane"`
				} `json:"data"`
			}
			if json.Unmarshal(raw, &stEnv) != nil {
				return true
			}
			return stEnv.Data.Pane.Takeover.Locked
		}, 4*time.Second, 100*time.Millisecond).Should(BeFalse())

		code, _ = doUDSJSON(client, http.MethodPost, "http://localhost/api/v1/panes/core:default:t3/input", nil, fmt.Sprintf(
			`{"lease_id":%q,"pane_generation":%d,"stepup_token":%q,"data_b64":%q}`,
			winnerLease, liveGen, winnerToken, base64.StdEncoding.EncodeToString([]byte("late\n")),
		))
		Expect(code).To(Equal(http.StatusForbidden))

		rawDefaultAfter, err := os.ReadFile(defaultStateFile)
		Expect(err).NotTo(HaveOccurred())
		var defaultAfter struct {
			EnvChecks  []fakeEnvCheck `json:"env_checks"`
			Violations []string       `json:"violations"`
		}
		Expect(json.Unmarshal(rawDefaultAfter, &defaultAfter)).To(Succeed())
		Expect(defaultAfter.Violations).To(BeEmpty())
		for _, ec := range defaultAfter.EnvChecks {
			Expect(ec.HadAquariumContext).To(BeFalse())
			Expect(ec.HadHCSocket).To(BeFalse())
			Expect(ec.HadHCTerminal).To(BeFalse())
			Expect(ec.HadHerdrEnv).To(BeFalse())
		}

		// Audit log checks: 0600, redacted tokens, contains session_created, session_deleted, and byte_count:2.
		auditSt, err := os.Lstat(paths.AuditLogPath)
		Expect(err).NotTo(HaveOccurred())
		Expect(auditSt.Mode().Perm()).To(Equal(os.FileMode(0o600)))
		auditRaw, err := os.ReadFile(paths.AuditLogPath)
		Expect(err).NotTo(HaveOccurred())
		auditText := string(auditRaw)
		Expect(auditText).NotTo(ContainSubstring(winnerToken))
		Expect(auditText).NotTo(ContainSubstring(opsCreateTok))
		Expect(auditText).NotTo(ContainSubstring(delPurgeTok))
		Expect(auditText).To(ContainSubstring(`"event":"session_created"`))
		Expect(auditText).To(ContainSubstring(`"event":"session_deleted"`))
		Expect(auditText).To(ContainSubstring(`"byte_count":2`))

		cancel()
		Expect(<-errCh).NotTo(HaveOccurred())
		Expect(syscall.Kill(defaultPID, 0)).To(Succeed())
	})
})
