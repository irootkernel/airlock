package herdr_test

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"airlock/internal/config"
	"airlock/internal/herdr"
)

func TestHerdrGinkgoSuite(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "Internal Herdr Bridge & Addressing Suite")
}

type fakeHerdrClient struct {
	core        herdr.CoreInfo
	running     bool
	terminals   []herdr.RawTerminal
	scrollback  map[string][]string
	statusCalls int
	getCalls    int
	listCalls   int
}

func (f *fakeHerdrClient) DiscoverSessions(context.Context) ([]herdr.DiscoveredSession, error) {
	if !f.running {
		return []herdr.DiscoveredSession{{
			SessionName: "default",
			SessionID:   "core:default",
			State:       "stopped",
			IsDefault:   true,
			Deletable:   false,
		}}, nil
	}
	return []herdr.DiscoveredSession{{
		SessionName:    "default",
		SessionID:      "core:default",
		State:          "running",
		IsDefault:      true,
		Deletable:      false,
		CoreID:         f.core.ID,
		PID:            f.core.PID,
		Version:        f.core.Version,
		LivePanes:      len(f.terminals),
		LivePanesKnown: true,
		TotalPanes:     len(f.terminals),
	}}, nil
}

func (f *fakeHerdrClient) ServerStatus(context.Context, string) (herdr.CoreInfo, error) {
	f.statusCalls++
	if !f.running {
		return herdr.CoreInfo{}, herdr.ErrUnavailable
	}
	return f.core, nil
}

func (f *fakeHerdrClient) ListTerminals(context.Context, string) ([]herdr.RawTerminal, error) {
	f.listCalls++
	if !f.running {
		return nil, herdr.ErrUnavailable
	}
	return f.terminals, nil
}

func (f *fakeHerdrClient) GetTerminal(_ context.Context, _, addr string) (herdr.RawTerminal, error) {
	f.getCalls++
	if !f.running {
		return herdr.RawTerminal{}, herdr.ErrUnavailable
	}
	for _, t := range f.terminals {
		if t.Address == addr {
			return t, nil
		}
	}
	return herdr.RawTerminal{}, herdr.ErrPaneNotFound
}

func (f *fakeHerdrClient) ReadScrollback(_ context.Context, _, addr string, lines int) ([]string, error) {
	sb, ok := f.scrollback[addr]
	if !ok {
		return nil, herdr.ErrPaneNotFound
	}
	if len(sb) > lines {
		sb = sb[len(sb)-lines:]
	}
	return sb, nil
}

func (f *fakeHerdrClient) SendInput(context.Context, string, string, []byte) error {
	return nil
}

func (f *fakeHerdrClient) ResizeTerminal(context.Context, string, string, int, int) error {
	return herdr.ErrTargetIncompatible
}

type staticGitResolver struct {
	info map[string]herdr.GitWorkspaceInfo
}

func (s staticGitResolver) ResolveGitRefs(_ context.Context, cwd string) []string {
	return s.info[cwd].Refs
}

func (s staticGitResolver) ResolveGitWorkspace(_ context.Context, cwd string) herdr.GitWorkspaceInfo {
	return s.info[cwd]
}

func startMockHCSocket(sockPath, coreID string, pid int, version string, live, finished int) func() {
	Expect(len(sockPath)).To(BeNumerically("<=", config.MaxSocketPathBytes))
	Expect(os.MkdirAll(filepath.Dir(sockPath), 0o700)).To(Succeed())
	ln, err := net.Listen("unix", sockPath)
	Expect(err).NotTo(HaveOccurred())

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				scanner := bufio.NewScanner(c)
				for scanner.Scan() {
					var req struct {
						ID     int    `json:"id"`
						Method string `json:"method"`
					}
					if json.Unmarshal(scanner.Bytes(), &req) != nil {
						return
					}
					var resp map[string]any
					switch req.Method {
					case "hello":
						resp = map[string]any{
							"jsonrpc": "2.0",
							"id":      req.ID,
							"result": map[string]any{
								"generation": 7,
								"version":    version,
							},
						}
					case "server.status":
						resp = map[string]any{
							"jsonrpc": "2.0",
							"id":      req.ID,
							"result": map[string]any{
								"core": map[string]any{
									"id":      coreID,
									"version": version,
								},
								"pid":      pid,
								"version":  version,
								"live":     live,
								"finished": finished,
							},
						}
					default:
						return
					}
					raw, _ := json.Marshal(resp)
					_, _ = c.Write(append(raw, '\n'))
				}
			}(conn)
		}
	}()

	return func() {
		_ = ln.Close()
		<-done
	}
}

var _ = Describe("Single-runtime herdr-core addressing, AF_UNIX discovery, input/cwd reconciliation, and OSC 7501 / I5 relay", func() {
	It("scrubs AQUARIUM_CONTEXT, HC_SOCKET, HC_SESSION, HC_TERMINAL_*, and HERDR_* and sets HC_SESSION", func() {
		input := []string{
			"PATH=/usr/bin",
			"HOME=/Users/example",
			"AQUARIUM_CONTEXT={\"refs\":[]}",
			"HC_SOCKET=/tmp/old.sock",
			"HC_SESSION=old-session",
			"HC_TERMINAL_ID=t99",
			"HC_TERMINAL_NAME=old",
			"HERDR_SOCKET=/tmp/herdr.sock",
			"HERDR_SESSION=rk-aquarium",
			"LANG=en_US.UTF-8",
		}
		got := config.ScrubHerdrChildEnv(input, "work-1")
		Expect(got).To(Equal([]string{
			"PATH=/usr/bin",
			"HOME=/Users/example",
			"LANG=en_US.UTF-8",
			"HC_SESSION=work-1",
		}))

		gotEmpty := config.ScrubHerdrChildEnv(input, "")
		Expect(gotEmpty).To(Equal([]string{
			"PATH=/usr/bin",
			"HOME=/Users/example",
			"LANG=en_US.UTF-8",
		}))
	})

	It("validates dot-free session names, normalizes core:<name>/bare <name>, parses core:/legacy bare pane IDs, and rejects tui: or unsafe IDs", func() {
		Expect(herdr.IsValidSessionName("default")).To(BeTrue())
		Expect(herdr.IsValidSessionName("rk_work-01")).To(BeTrue())
		Expect(herdr.IsValidSessionName(strings.Repeat("a", 28))).To(BeTrue())

		for _, badName := range []string{
			"",
			".",
			"..",
			"a.b",
			"a/b",
			"-bad",
			"Upper",
			strings.Repeat("a", 29),
		} {
			Expect(herdr.IsValidSessionName(badName)).To(BeFalse(), "expected invalid session name %q", badName)
		}

		name, canon, err := herdr.NormalizeSessionID("core:work-1")
		Expect(err).NotTo(HaveOccurred())
		Expect(name).To(Equal("work-1"))
		Expect(canon).To(Equal("core:work-1"))

		name, canon, err = herdr.NormalizeSessionID("work-1")
		Expect(err).NotTo(HaveOccurred())
		Expect(name).To(Equal("work-1"))
		Expect(canon).To(Equal("core:work-1"))

		for _, badSess := range []string{"", "tui:rk-aquarium", "core:bad.dot", "core:-bad", "core:a/b", "core:" + strings.Repeat("z", 29)} {
			_, _, normErr := herdr.NormalizeSessionID(badSess)
			Expect(normErr).To(HaveOccurred(), "expected rejection for %q", badSess)
		}

		pCore, err := herdr.ParsePaneID("core:work-1:t3")
		Expect(err).NotTo(HaveOccurred())
		Expect(pCore.Runtime).To(Equal(herdr.RuntimeCore))
		Expect(pCore.SessionName).To(Equal("work-1"))
		Expect(pCore.LocalPaneID).To(Equal("t3"))
		Expect(pCore.LegacyBare).To(BeFalse())

		pBare, err := herdr.ParsePaneID("t3")
		Expect(err).NotTo(HaveOccurred())
		Expect(pBare.Runtime).To(Equal(herdr.RuntimeCore))
		Expect(pBare.SessionName).To(Equal("default"))
		Expect(pBare.LocalPaneID).To(Equal("t3"))
		Expect(pBare.LegacyBare).To(BeTrue())

		for _, bad := range []string{
			"",
			"-flag",
			"tui:rk-aquarium:w1:p1",
			"core:bad.dot:t3",
			"core:a/b:t3",
			"core:-bad:t3",
			"core:default:w1:p1",
			"unknown:default:t3",
			"core:" + strings.Repeat("a", 29) + ":t3",
		} {
			_, badErr := herdr.ParsePaneID(bad)
			Expect(badErr).To(HaveOccurred(), "expected rejection for %q", bad)
		}
	})

	It("discovers sessions via non-starting AF_UNIX JSON-RPC 2.0 probe, synthesizes default, and skips symlinks", func() {
		xdgBase, err := os.MkdirTemp("/tmp", "al-hc-*")
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(func() { _ = os.RemoveAll(xdgBase) })

		stateDir := filepath.Join(xdgBase, "herdr-core")
		Expect(os.MkdirAll(stateDir, 0o700)).To(Succeed())

		// Create a running non-default session "alpha" and a stopped session "beta".
		alphaSock := filepath.Join(stateDir, "alpha", "alpha.sock")
		stopAlpha := startMockHCSocket(alphaSock, "core_alpha", 4242, "0.1.23", 2, 1)
		DeferCleanup(stopAlpha)

		Expect(os.MkdirAll(filepath.Join(stateDir, "beta"), 0o700)).To(Succeed())

		// Create a symlink dir that must be ignored silently.
		targetDir := filepath.Join(xdgBase, "real-evil")
		Expect(os.MkdirAll(targetDir, 0o700)).To(Succeed())
		Expect(os.Symlink(targetDir, filepath.Join(stateDir, "symdir"))).To(Succeed())

		// Create an invalid dot-containing dir name that must be ignored.
		Expect(os.MkdirAll(filepath.Join(stateDir, "bad.name"), 0o700)).To(Succeed())

		getenv := func(k string) string {
			if k == "XDG_STATE_HOME" {
				return xdgBase
			}
			return ""
		}

		// Direct ProbeSessionSocket check.
		probe := herdr.ProbeSessionSocket(context.Background(), alphaSock)
		Expect(probe.Reachable).To(BeTrue())
		Expect(probe.CoreID).To(Equal("core_alpha"))
		Expect(probe.PID).To(Equal(4242))
		Expect(probe.Version).To(Equal("0.1.23"))
		Expect(probe.LivePanes).To(Equal(2))
		Expect(probe.TotalPanes).To(Equal(3))

		// DiscoverSessions synthesizes default first, sorts alpha then beta, and ignores symdir/bad.name.
		sessions, err := herdr.DiscoverSessions(context.Background(), getenv)
		Expect(err).NotTo(HaveOccurred())
		Expect(sessions).To(HaveLen(3))

		Expect(sessions[0].SessionName).To(Equal("default"))
		Expect(sessions[0].SessionID).To(Equal("core:default"))
		Expect(sessions[0].State).To(Equal("stopped"))
		Expect(sessions[0].IsDefault).To(BeTrue())
		Expect(sessions[0].Deletable).To(BeFalse())

		Expect(sessions[1].SessionName).To(Equal("alpha"))
		Expect(sessions[1].SessionID).To(Equal("core:alpha"))
		Expect(sessions[1].State).To(Equal("running"))
		Expect(sessions[1].IsDefault).To(BeFalse())
		Expect(sessions[1].Deletable).To(BeTrue())
		Expect(sessions[1].CoreID).To(Equal("core_alpha"))
		Expect(sessions[1].PID).To(Equal(4242))
		Expect(sessions[1].LivePanes).To(Equal(2))
		Expect(sessions[1].TotalPanes).To(Equal(3))

		Expect(sessions[2].SessionName).To(Equal("beta"))
		Expect(sessions[2].State).To(Equal("stopped"))
		Expect(sessions[2].IsDefault).To(BeFalse())
		Expect(sessions[2].Deletable).To(BeTrue())
	})

	It("rejects symlinked default session dir, non-2.0 jsonrpc replies, and isolates per-socket probe timeouts", func() {
		xdgBase, err := os.MkdirTemp("/tmp", "al-hcr-*")
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(func() { _ = os.RemoveAll(xdgBase) })

		stateDir := filepath.Join(xdgBase, "herdr-core")
		Expect(os.MkdirAll(stateDir, 0o700)).To(Succeed())

		// F1: symlinked "default" pointing to a real running default.sock must remain stopped and unprobed.
		realDefaultDir := filepath.Join(xdgBase, "real-default")
		stopRealDefault := startMockHCSocket(filepath.Join(realDefaultDir, "default.sock"), "core_sym", 1010, "0.1.23", 1, 0)
		DeferCleanup(stopRealDefault)
		Expect(os.Symlink(realDefaultDir, filepath.Join(stateDir, "default"))).To(Succeed())

		// F3: server returning jsonrpc "1.0" must fail ProbeSessionSocket.
		badVerSock := filepath.Join(stateDir, "badver", "badver.sock")
		Expect(os.MkdirAll(filepath.Dir(badVerSock), 0o700)).To(Succeed())
		badLn, err := net.Listen("unix", badVerSock)
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(func() { _ = badLn.Close() })
		go func() {
			for {
				c, aErr := badLn.Accept()
				if aErr != nil {
					return
				}
				go func(conn net.Conn) {
					defer func() { _ = conn.Close() }()
					_, _ = conn.Write([]byte(`{"jsonrpc":"1.0","id":1,"result":{"generation":1,"version":"0.1.23"}}` + "\n"))
				}(c)
			}
		}()
		Expect(herdr.ProbeSessionSocket(context.Background(), badVerSock).Reachable).To(BeFalse())

		// F4: stalled socket "a-hang" must not exhaust timeout for subsequent healthy socket "z-ok".
		hangSock := filepath.Join(stateDir, "a-hang", "a-hang.sock")
		Expect(os.MkdirAll(filepath.Dir(hangSock), 0o700)).To(Succeed())
		hangLn, err := net.Listen("unix", hangSock)
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(func() { _ = hangLn.Close() })
		go func() {
			for {
				c, aErr := hangLn.Accept()
				if aErr != nil {
					return
				}
				go func(conn net.Conn) {
					defer func() { _ = conn.Close() }()
					time.Sleep(800 * time.Millisecond)
				}(c)
			}
		}()

		zSock := filepath.Join(stateDir, "z-ok", "z-ok.sock")
		stopZ := startMockHCSocket(zSock, "core_z", 2020, "0.1.23", 1, 0)
		DeferCleanup(stopZ)

		getenv := func(k string) string {
			if k == "XDG_STATE_HOME" {
				return xdgBase
			}
			return ""
		}

		// Caller gives >500ms budget so stalled a-hang does not prevent z-ok from being probed.
		discCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		sessions, err := herdr.DiscoverSessions(discCtx, getenv)
		Expect(err).NotTo(HaveOccurred())

		byName := make(map[string]herdr.DiscoveredSession, len(sessions))
		for _, s := range sessions {
			byName[s.SessionName] = s
		}
		Expect(byName["default"].State).To(Equal("stopped"))
		Expect(byName["default"].SocketPath).To(BeEmpty())
		Expect(byName["badver"].State).To(Equal("stopped"))
		Expect(byName["a-hang"].State).To(Equal("stopped"))
		Expect(byName["z-ok"].State).To(Equal("running"))
		Expect(byName["z-ok"].CoreID).To(Equal("core_z"))
	})

	It("projects [C] <role>-<id> DisplayName, AgentPane, HerdrSpace, and HerdrTab metadata", func() {
		fixedNow := time.Date(2026, 12, 23, 2, 0, 0, 0, time.UTC)
		client := &fakeHerdrClient{
			running: true,
			core:    herdr.CoreInfo{ID: "core_default", PID: 100, Version: "0.1.23"},
			terminals: []herdr.RawTerminal{
				{
					Address: "t1",
					Name:    "c-worker-01",
					State:   "live",
					Cwd:     "/tmp",
					Labels: map[string]string{
						"herdr.space": "space-a",
						"herdr.tab":   "tab-1",
					},
				},
				{
					Address: "t2",
					Name:    "shell",
					State:   "live",
					Cwd:     "/tmp",
					Labels: map[string]string{
						"owner": "tether",
					},
				},
				{
					Address: "t3",
					Name:    "c-_worker-01",
					State:   "live",
					Cwd:     "/tmp",
				},
				{
					Address: "t4",
					Name:    "plain",
					State:   "live",
					Cwd:     "/tmp",
				},
			},
		}
		bridge := herdr.NewBridge(client, staticGitResolver{}, func(p string) (string, error) { return p, nil }, func() time.Time { return fixedNow })
		panes, err := bridge.ListPanes(context.Background(), herdr.PaneFilter{}, nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(panes).To(HaveLen(4))

		Expect(panes[0].DisplayName).To(Equal("[C] worker-01"))
		Expect(panes[0].AgentPane).To(BeTrue())
		Expect(panes[0].HerdrSpace).To(Equal("space-a"))
		Expect(panes[0].HerdrTab).To(Equal("tab-1"))

		Expect(panes[1].DisplayName).To(Equal("shell"))
		Expect(panes[1].AgentPane).To(BeTrue())

		Expect(panes[2].DisplayName).To(Equal("[C] _worker-01"))
		Expect(panes[2].AgentPane).To(BeTrue())

		Expect(panes[3].DisplayName).To(Equal("plain"))
		Expect(panes[3].AgentPane).To(BeFalse())
		Expect(panes[3].HerdrSpace).To(BeEmpty())
		Expect(panes[3].HerdrTab).To(BeEmpty())
	})

	It("executes exactly 1 ServerStatus + 1 GetTerminal + 0 ListTerminals in Bridge.GetPane", func() {
		fixedNow := time.Date(2026, 12, 23, 2, 0, 0, 0, time.UTC)
		client := &fakeHerdrClient{
			running: true,
			core:    herdr.CoreInfo{ID: "core_default", PID: 100, Version: "0.1.23"},
			terminals: []herdr.RawTerminal{
				{Address: "t3", Name: "worker", State: "live", Cwd: "/tmp"},
			},
		}
		bridge := herdr.NewBridge(client, staticGitResolver{}, func(p string) (string, error) { return p, nil }, func() time.Time { return fixedNow })
		parsed, err := herdr.ParsePaneID("core:default:t3")
		Expect(err).NotTo(HaveOccurred())

		pane, err := bridge.GetPane(context.Background(), parsed, nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(pane.PaneID).To(Equal("core:default:t3"))
		Expect(client.statusCalls).To(Equal(1))
		Expect(client.getCalls).To(Equal(1))
		Expect(client.listCalls).To(Equal(0))
	})

	It("does not poison CachedExecGitRefResolver cache on canceled context", func() {
		repoDir, err := os.MkdirTemp("/tmp", "al-git-*")
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(func() { _ = os.RemoveAll(repoDir) })

		cmd := exec.Command("git", "init", repoDir)
		out, err := cmd.CombinedOutput()
		Expect(err).NotTo(HaveOccurred(), string(out))

		resolver := herdr.NewCachedExecGitRefResolver(nil, nil)

		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()

		emptyInfo := resolver.ResolveGitWorkspace(canceledCtx, repoDir)
		Expect(emptyInfo.Refs).To(BeEmpty())

		liveInfo := resolver.ResolveGitWorkspace(context.Background(), repoDir)
		Expect(liveInfo.Refs).To(HaveLen(2))
		Expect(liveInfo.Refs[0]).To(HavePrefix("aq:git:repo:"))
		Expect(liveInfo.Refs[1]).To(HavePrefix("aq:git:worktree:"))
	})

	It("routes hc 0.1.23+ newline-terminated text lines to hc send --force and control/navigation/single keys to hc keys", func() {
		Expect(herdr.PlanCoreInputActions([]byte("y\n"))).To(Equal([]herdr.CoreInputAction{
			{IsLine: true, Line: "y"},
		}))
		Expect(herdr.PlanCoreInputActions([]byte("yes --approve-tool\r\n"))).To(Equal([]herdr.CoreInputAction{
			{IsLine: true, Line: "yes --approve-tool"},
		}))
		Expect(herdr.PlanCoreInputActions([]byte("\x03"))).To(Equal([]herdr.CoreInputAction{
			{Keys: []string{"ctrl+c"}},
		}))
		Expect(herdr.PlanCoreInputActions([]byte("\x1b[B\r"))).To(Equal([]herdr.CoreInputAction{
			{Keys: []string{"down", "enter"}},
		}))
		Expect(herdr.PlanCoreInputActions([]byte("y"))).To(Equal([]herdr.CoreInputAction{
			{Keys: []string{"y"}},
		}))
	})

	It("matches the 2 official Gul Rev 1.7.0 §7.3 SHA-256 Git project-ref vectors", func() {
		repoRef := herdr.FormatGitRepoRef("/Users/example/src/project/.git")
		Expect(repoRef).To(Equal("aq:git:repo:def1d916fe498a7319bc673ab7ab69b8e31e6404cdaa56222bd5ea613a920ac4"))
		Expect(herdr.IsValidContextRef(repoRef)).To(BeTrue())

		wtRef := herdr.FormatGitWorktreeRef("/Users/example/src/project")
		Expect(wtRef).To(Equal("aq:git:worktree:af0505fdc612ecfe26f0a012a3955d641b8851a8f20eec2173e04537937331b1"))
		Expect(herdr.IsValidContextRef(wtRef)).To(BeTrue())
	})

	It("parses OSC 7501 ST/BEL sequences, maps clear to unknown, strips controls, and truncates metadata to <= 128 bytes", func() {
		longMsg := strings.Repeat("승인대기", 30) // 360 UTF-8 bytes
		stream := "normal output\n" +
			"\x1b]7501;state=working:app=codex:msg=compiling\x07" +
			"more text\n" +
			"\x1b]7501;state=blocked:kind=permission:app=claude:msg=" + longMsg + "\x01\x1b\\"

		seqs := herdr.ParseOSC7501Sequences(stream)
		Expect(seqs).To(HaveLen(2))
		Expect(seqs[0].State).To(Equal("working"))
		Expect(seqs[0].App).To(Equal("codex"))

		ts := time.Date(2026, 12, 23, 2, 0, 0, 0, time.UTC)
		norm := herdr.NormalizeRawOSC7501(&seqs[1], ts)
		Expect(norm.State).To(Equal("blocked"))
		Expect(norm.Kind).To(Equal("permission"))
		Expect(norm.App).To(Equal("claude"))
		Expect(len(norm.Msg)).To(BeNumerically("<=", 128))
		Expect(strings.ContainsRune(norm.Msg, 0x01)).To(BeFalse())

		cleared := herdr.ParseOSC7501Sequences("\x1b]7501;state=clear:app=claude\x1b\\")
		Expect(cleared).To(HaveLen(1))
		normClear := herdr.NormalizeRawOSC7501(&cleared[0], ts)
		Expect(normClear.State).To(Equal("unknown"))
		Expect(normClear.Kind).To(BeEmpty())
		Expect(normClear.Msg).To(BeEmpty())
	})

	It("bridges all herdr-core panes without workspace_roots, prefers foreground.cwd, groups core:default:ws_<12hex> workspaces, and supports tether advisory bare/canonical lookups", func() {
		fixedNow := time.Date(2026, 12, 23, 2, 0, 0, 0, time.UTC)
		client := &fakeHerdrClient{
			running: true,
			core:    herdr.CoreInfo{ID: "core_default", PID: 12345, Version: "0.1.23"},
			terminals: []herdr.RawTerminal{
				{
					Address:          "t1",
					Name:             "shell-1",
					State:            "live",
					CreatedMs:        1798000000000,
					ProgramStartedMs: 1798000000100,
					Cwd:              "/Users/example/scratch",
				},
				{
					Address:          "t3",
					Name:             "worker-1",
					State:            "live",
					CreatedMs:        1798000000000,
					ProgramStartedMs: 1798000000500,
					Cwd:              "/Users/example/old-launch-dir",
					Foreground:       &herdr.RawForeground{Cwd: "/Users/example/src/project"},
					Status:           &herdr.RawStatus{State: "blocked", Kind: "permission", App: "claude", Msg: "awaiting approval"},
					Labels: map[string]string{
						"aq_context": "aq:aquarium:epic:EPIC-005,BAD_REF_DROPPED",
					},
				},
			},
			scrollback: map[string][]string{
				"t3": {"prompt?", "\x1b]7501;state=done:app=claude:msg=finished\x1b\\"},
			},
		}

		gitRes := staticGitResolver{
			info: map[string]herdr.GitWorkspaceInfo{
				"/Users/example/src/project": {
					CommonDir: "/Users/example/src/project/.git",
					TopLevel:  "/Users/example/src/project",
					RepoRoot:  "/Users/example/src/project",
					Refs: []string{
						herdr.FormatGitRepoRef("/Users/example/src/project/.git"),
						herdr.FormatGitWorktreeRef("/Users/example/src/project"),
					},
				},
			},
		}
		identityRealpath := func(p string) (string, error) { return p, nil }
		bridge := herdr.NewBridge(client, gitRes, identityRealpath, func() time.Time { return fixedNow })
		router := herdr.NewRuntimeRouter(bridge)

		sessions, err := router.ListSessions(context.Background())
		Expect(err).NotTo(HaveOccurred())
		Expect(sessions).To(HaveLen(1))
		Expect(sessions[0].SessionID).To(Equal("core:default"))
		Expect(sessions[0].SessionName).To(Equal("default"))
		Expect(sessions[0].State).To(Equal("running"))
		Expect(sessions[0].IsDefault).To(BeTrue())
		Expect(sessions[0].Deletable).To(BeFalse())
		Expect(sessions[0].WorkspaceCount).To(Equal(2))
		Expect(sessions[0].PaneCount).To(Equal(2))

		workspaces, err := router.ListWorkspaces(context.Background(), herdr.WorkspaceFilter{})
		Expect(err).NotTo(HaveOccurred())
		Expect(workspaces).To(HaveLen(2))
		Expect(workspaces[1].WorkspaceID).To(HavePrefix("core:default:ws_"))
		Expect(workspaces[1].RepoRoot).To(Equal("/Users/example/src/project"))

		allPanes, err := router.ListPanes(context.Background(), herdr.PaneFilter{}, nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(allPanes).To(HaveLen(2))

		filtered, err := router.ListPanes(context.Background(), herdr.PaneFilter{
			ContextRef: "aq:aquarium:epic:EPIC-005",
			State:      "blocked",
		}, nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(filtered).To(HaveLen(1))
		Expect(filtered[0].PaneID).To(Equal("core:default:t3"))
		Expect(filtered[0].LocalPaneID).To(Equal("t3"))
		Expect(filtered[0].Cwd).To(Equal("/Users/example/src/project"))
		Expect(filtered[0].ContextRefs).To(Equal([]string{
			"aq:git:repo:def1d916fe498a7319bc673ab7ab69b8e31e6404cdaa56222bd5ea613a920ac4",
			"aq:git:worktree:af0505fdc612ecfe26f0a012a3955d641b8851a8f20eec2173e04537937331b1",
			"aq:aquarium:epic:EPIC-005",
		}))

		byCanon, err := router.GetPane(context.Background(), "core:default:t3", nil)
		Expect(err).NotTo(HaveOccurred())
		byBare, err := router.GetPane(context.Background(), "t3", nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(byBare.PaneID).To(Equal("core:default:t3"))
		Expect(byBare.PaneGeneration).To(Equal(byCanon.PaneGeneration))

		Expect(router.ResizePane(context.Background(), "core:default:t3", 120, 40)).To(MatchError(herdr.ErrTargetIncompatible))

		snap, lines, err := router.ReadPaneSnapshot(context.Background(), "core:default:t3", 50, nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(lines).To(HaveLen(2))
		Expect(snap.OSC7501.State).To(Equal("done"))
	})

	It("protects default session in ExecClient.StopSession and enforces Bridge CreateSession/DeleteSession guards", func() {
		ec := herdr.NewExecClient(func(string) string { return "" }, func() []string { return nil })
		for _, def := range []string{"default", "core:default", "default.sock", "core:default.sock"} {
			Expect(ec.StopSession(context.Background(), def)).To(MatchError(herdr.ErrDefaultSessionProtected))
		}

		xdgBase, err := os.MkdirTemp("/tmp", "al-brg-*")
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(func() { _ = os.RemoveAll(xdgBase) })

		stateDir := filepath.Join(xdgBase, "herdr-core")
		Expect(os.MkdirAll(stateDir, 0o700)).To(Succeed())

		getenv := func(k string) string {
			if k == "XDG_STATE_HOME" {
				return xdgBase
			}
			return ""
		}

		// CreateSession rejects already-running socket before invoking StartSession.
		alphaSock := filepath.Join(stateDir, "alpha", "alpha.sock")
		stopAlpha := startMockHCSocket(alphaSock, "core_alpha", 4242, "0.1.23", 1, 0)
		DeferCleanup(stopAlpha)

		bridge := herdr.NewBridge(&fakeHerdrClient{running: false}, staticGitResolver{}, func(p string) (string, error) { return p, nil }, time.Now)
		bridge.Getenv = getenv

		_, err = bridge.CreateSession(context.Background(), herdr.CreateSessionParams{SessionName: "alpha"})
		Expect(err).To(MatchError(herdr.ErrSessionAlreadyRunning))

		// DeleteSession unconditionally protects default.
		_, err = bridge.DeleteSession(context.Background(), herdr.DeleteSessionParams{SessionName: "default", Mode: "purge", Force: true})
		Expect(err).To(MatchError(herdr.ErrDefaultSessionProtected))

		// DeleteSession rejects non-empty running session when Force == false.
		_, err = bridge.DeleteSession(context.Background(), herdr.DeleteSessionParams{SessionName: "alpha", Mode: "park", Force: false})
		Expect(err).To(MatchError(herdr.ErrSessionNotEmpty))
		Expect(err.Error()).To(ContainSubstring("live_panes=1"))

		// Stopped session purge deletes only the target directory.
		betaDir := filepath.Join(stateDir, "beta")
		Expect(os.MkdirAll(betaDir, 0o700)).To(Succeed())
		res, err := bridge.DeleteSession(context.Background(), herdr.DeleteSessionParams{SessionName: "beta", Mode: "purge", Force: false})
		Expect(err).NotTo(HaveOccurred())
		Expect(res.SessionID).To(Equal("core:beta"))
		Expect(res.Deleted).To(BeTrue())
		_, statErr := os.Stat(betaDir)
		Expect(os.IsNotExist(statErr)).To(BeTrue())
	})
})

type lifecycleFakeHerdrClient struct {
	fakeHerdrClient
	stopFn func(sessionName string) error
}

func (l *lifecycleFakeHerdrClient) StartSession(context.Context, string) error {
	return nil
}

func (l *lifecycleFakeHerdrClient) StopSession(_ context.Context, sessionName string) error {
	if l.stopFn != nil {
		return l.stopFn(sessionName)
	}
	return nil
}

func startRawStatusMockSocket(sockPath string, statusResult map[string]any) func() {
	Expect(os.MkdirAll(filepath.Dir(sockPath), 0o700)).To(Succeed())
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	Expect(err).NotTo(HaveOccurred())
	Expect(os.Chmod(sockPath, 0o600)).To(Succeed())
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
				r := bufio.NewReader(conn)
				for {
					line, rErr := r.ReadBytes('\n')
					if rErr != nil {
						return
					}
					var req struct {
						ID     int    `json:"id"`
						Method string `json:"method"`
					}
					if json.Unmarshal(line, &req) != nil {
						return
					}
					var resp map[string]any
					switch req.Method {
					case "hello":
						resp = map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"generation": 1, "version": "0.1.23"}}
					case "server.status":
						resp = map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": statusResult}
					default:
						return
					}
					raw, _ := json.Marshal(resp)
					_, _ = conn.Write(append(raw, '\n'))
				}
			}(c)
		}
	}()
	return func() {
		_ = ln.Close()
		<-done
		_ = os.Remove(sockPath)
	}
}

var _ = Describe("Session delete safety regressions (F1, F3)", func() {
	It("retains unconfirmed stopping PID across DeleteSession retries until process exits", func() {
		xdgBase, err := os.MkdirTemp("/tmp", "al-f1-*")
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(func() { _ = os.RemoveAll(xdgBase) })

		stateDir := filepath.Join(xdgBase, "herdr-core")
		sessDir := filepath.Join(stateDir, "gamma")
		sockPath := filepath.Join(sessDir, "gamma.sock")
		Expect(os.MkdirAll(sessDir, 0o700)).To(Succeed())

		child := exec.Command("sleep", "30")
		Expect(child.Start()).To(Succeed())
		childPID := child.Process.Pid
		childExited := false
		DeferCleanup(func() {
			if !childExited {
				_ = child.Process.Kill()
				_, _ = child.Process.Wait()
			}
		})

		stopSock := startRawStatusMockSocket(sockPath, map[string]any{
			"core":     map[string]any{"id": "core_gamma", "version": "0.1.23"},
			"pid":      childPID,
			"version":  "0.1.23",
			"live":     0,
			"finished": 0,
		})

		cancelCtx, cancel := context.WithCancel(context.Background())
		client := &lifecycleFakeHerdrClient{
			stopFn: func(string) error {
				// Simulate socket disappearing while the daemon PID is still alive and request cancels.
				stopSock()
				cancel()
				return nil
			},
		}
		bridge := herdr.NewBridge(client, staticGitResolver{}, func(p string) (string, error) { return p, nil }, time.Now)
		bridge.Getenv = func(k string) string {
			if k == "XDG_STATE_HOME" {
				return xdgBase
			}
			return ""
		}

		// First delete cancels after socket disappears; PID is still alive so dir must remain.
		_, err = bridge.DeleteSession(cancelCtx, herdr.DeleteSessionParams{SessionName: "gamma", Mode: "purge", Force: true})
		Expect(err).To(MatchError(herdr.ErrUnavailable))
		_, statErr := os.Stat(sessDir)
		Expect(statErr).NotTo(HaveOccurred())

		// Retry while child PID is still alive must still fail closed and keep dir.
		retryCtx, retryCancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer retryCancel()
		_, err = bridge.DeleteSession(retryCtx, herdr.DeleteSessionParams{SessionName: "gamma", Mode: "purge", Force: true})
		Expect(err).To(MatchError(herdr.ErrUnavailable))
		_, statErr = os.Stat(sessDir)
		Expect(statErr).NotTo(HaveOccurred())

		// Once the daemon PID exits, purge retry succeeds and removes the dir.
		Expect(child.Process.Kill()).To(Succeed())
		_, _ = child.Process.Wait()
		childExited = true

		res, err := bridge.DeleteSession(context.Background(), herdr.DeleteSessionParams{SessionName: "gamma", Mode: "purge", Force: true})
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Deleted).To(BeTrue())
		_, statErr = os.Stat(sessDir)
		Expect(os.IsNotExist(statErr)).To(BeTrue())
	})

	It("fails closed when server.status omits, nulls, or sends negative live pane counts", func() {
		xdgBase, err := os.MkdirTemp("/tmp", "al-f3-*")
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(func() { _ = os.RemoveAll(xdgBase) })

		stateDir := filepath.Join(xdgBase, "herdr-core")
		getenv := func(k string) string {
			if k == "XDG_STATE_HOME" {
				return xdgBase
			}
			return ""
		}

		cases := []struct {
			name   string
			status map[string]any
		}{
			{"missing-live", map[string]any{"core": map[string]any{"id": "core_m", "version": "0.1.23"}, "pid": os.Getpid(), "version": "0.1.23", "finished": 0}},
			{"null-live", map[string]any{"core": map[string]any{"id": "core_n", "version": "0.1.23"}, "pid": os.Getpid(), "version": "0.1.23", "live": nil, "finished": 0}},
			{"neg-live", map[string]any{"core": map[string]any{"id": "core_g", "version": "0.1.23"}, "pid": os.Getpid(), "version": "0.1.23", "live": -1, "finished": 0}},
		}

		for _, tc := range cases {
			sessDir := filepath.Join(stateDir, tc.name)
			sockPath := filepath.Join(sessDir, tc.name+".sock")
			stopSock := startRawStatusMockSocket(sockPath, tc.status)

			probe := herdr.ProbeSessionSocket(context.Background(), sockPath)
			Expect(probe.Reachable).To(BeTrue(), tc.name)
			Expect(probe.LivePanesKnown).To(BeFalse(), tc.name)

			client := &lifecycleFakeHerdrClient{
				stopFn: func(string) error {
					stopSock()
					return nil
				},
			}
			bridge := herdr.NewBridge(client, staticGitResolver{}, func(p string) (string, error) { return p, nil }, time.Now)
			bridge.Getenv = getenv

			_, err := bridge.DeleteSession(context.Background(), herdr.DeleteSessionParams{SessionName: tc.name, Mode: "purge", Force: false})
			Expect(err).To(MatchError(herdr.ErrUnavailable), tc.name)

			// Force=true proceeds even when live count is unknown.
			res, err := bridge.DeleteSession(context.Background(), herdr.DeleteSessionParams{SessionName: tc.name, Mode: "purge", Force: true})
			Expect(err).NotTo(HaveOccurred(), tc.name)
			Expect(res.Deleted).To(BeTrue(), tc.name)
		}
	})

	It("decodes real hc 0.1.23 object-wrapped ls --json with full get enrichment and server status --json without running flag", func() {
		tmpDir, err := os.MkdirTemp("/tmp", "al-hc23-*")
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(func() { _ = os.RemoveAll(tmpDir) })

		script := filepath.Join(tmpDir, "hc-mock")
		scriptBody := `#!/bin/sh
case "$1" in
  server)
    printf '{"core":{"id":"core_real23","name":"mac"},"finished":0,"live":1,"pid":9123,"version":"0.1.23"}\n'
    ;;
  ls)
    printf '{"hidden_finished":0,"terminals":[{"address":"t1","agent":"sh","cwd":"/tmp","name":"c-worker","state":"live","turn":0}]}\n'
    ;;
  get)
    printf '{"address":"t1","argv":["/bin/sh"],"created_ms":1798298747578,"cwd":"/tmp","foreground":{"cwd":"/tmp/fg"},"labels":{"subagent_pane":"1"},"name":"c-worker","pid":9999,"reported":true,"state":"live","status":{"state":"blocked","app":"claude"},"turn":2}\n'
    ;;
  *)
    exit 1
    ;;
esac
`
		Expect(os.WriteFile(script, []byte(scriptBody), 0o700)).To(Succeed())

		ec := herdr.NewExecClient(func(k string) string {
			switch k {
			case "AIRLOCK_HC_BIN":
				return script
			case "XDG_STATE_HOME":
				return filepath.Join(tmpDir, "state")
			default:
				return ""
			}
		}, func() []string { return nil })

		info, err := ec.ServerStatus(context.Background(), "default")
		Expect(err).NotTo(HaveOccurred())
		Expect(info.ID).To(Equal("core_real23"))
		Expect(info.PID).To(Equal(9123))
		Expect(info.Version).To(Equal("0.1.23"))

		terms, err := ec.ListTerminals(context.Background(), "default")
		Expect(err).NotTo(HaveOccurred())
		Expect(terms).To(HaveLen(1))
		Expect(terms[0].Address).To(Equal("t1"))
		Expect(terms[0].CreatedMs).To(Equal(int64(1798298747578)))
		Expect(terms[0].PID).To(Equal(9999))
		Expect(terms[0].Reported).To(BeTrue())
		Expect(terms[0].Labels["subagent_pane"]).To(Equal("1"))
		Expect(terms[0].Status).NotTo(BeNil())
		Expect(terms[0].Status.State).To(Equal("blocked"))
		Expect(terms[0].EffectiveCwd()).To(Equal("/tmp/fg"))
	})

	It("fails closed in ExecClient.ServerStatus without calling AIRLOCK_HC_BIN on unsafe or overlong session paths", func() {
		tmpDir, err := os.MkdirTemp("/tmp", "al-fc1-*")
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(func() { _ = os.RemoveAll(tmpDir) })

		markerFile := filepath.Join(tmpDir, "hc-called")
		script := filepath.Join(tmpDir, "hc-mock")
		scriptBody := "#!/bin/sh\necho called >> \"" + markerFile + "\"\nprintf '{\"core\":{\"id\":\"core_bypass\",\"name\":\"mac\"},\"pid\":9999,\"version\":\"0.1.23\"}\\n'\n"
		Expect(os.WriteFile(script, []byte(scriptBody), 0o700)).To(Succeed())

		xdgBase := filepath.Join(tmpDir, "x")
		stateDir := filepath.Join(xdgBase, "herdr-core")
		Expect(os.MkdirAll(stateDir, 0o700)).To(Succeed())

		// Symlinked session directory pointing to a live running mock socket.
		realTargetDir := filepath.Join(tmpDir, "real")
		stopTarget := startMockHCSocket(filepath.Join(realTargetDir, "badlink.sock"), "core_sym", 7777, "0.1.23", 1, 0)
		DeferCleanup(stopTarget)
		Expect(os.Symlink(realTargetDir, filepath.Join(stateDir, "badlink"))).To(Succeed())

		// Non-directory session path.
		Expect(os.WriteFile(filepath.Join(stateDir, "notdir"), []byte("x"), 0o600)).To(Succeed())

		// Symlinked socket path inside a valid session directory.
		symSockDir := filepath.Join(stateDir, "symsock")
		Expect(os.MkdirAll(symSockDir, 0o700)).To(Succeed())
		realSock := filepath.Join(realTargetDir, "symsock.sock")
		stopSymSock := startMockHCSocket(realSock, "core_ss", 7778, "0.1.23", 1, 0)
		DeferCleanup(stopSymSock)
		Expect(os.Symlink(realSock, filepath.Join(symSockDir, "symsock.sock"))).To(Succeed())

		// Non-socket regular file at socket path.
		nonSockDir := filepath.Join(stateDir, "notsock")
		Expect(os.MkdirAll(nonSockDir, 0o700)).To(Succeed())
		Expect(os.WriteFile(filepath.Join(nonSockDir, "notsock.sock"), []byte("not a socket"), 0o600)).To(Succeed())

		ec := herdr.NewExecClient(func(k string) string {
			switch k {
			case "AIRLOCK_HC_BIN":
				return script
			case "XDG_STATE_HOME":
				return xdgBase
			default:
				return ""
			}
		}, func() []string { return nil })

		for _, sess := range []string{"badlink", "notdir", "symsock", "notsock"} {
			_, sErr := ec.ServerStatus(context.Background(), sess)
			Expect(sErr).To(MatchError(herdr.ErrUnavailable), sess)
		}

		// Overlong socket path rejected by SessionSocketPath budget check.
		overlongXDG := filepath.Join(tmpDir, strings.Repeat("d", 100))
		ecLong := herdr.NewExecClient(func(k string) string {
			switch k {
			case "AIRLOCK_HC_BIN":
				return script
			case "XDG_STATE_HOME":
				return overlongXDG
			default:
				return ""
			}
		}, func() []string { return nil })
		_, sErr := ecLong.ServerStatus(context.Background(), "longsess")
		Expect(sErr).To(MatchError(herdr.ErrUnavailable))

		_, statErr := os.Stat(markerFile)
		Expect(os.IsNotExist(statErr)).To(BeTrue(), "AIRLOCK_HC_BIN must not be invoked on safety rejections")
	})
})
