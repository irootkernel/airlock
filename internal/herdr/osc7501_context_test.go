package herdr_test

import (
	"context"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"airlock/internal/herdr"
)

func TestHerdrGinkgoSuite(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "Internal Herdr Bridge & Addressing Suite")
}

type fakeHerdrClient struct {
	core        herdr.CoreInfo
	sessionName string
	running     bool
	terminals   []herdr.RawTerminal
	scrollback  map[string][]string
}

func (f *fakeHerdrClient) SessionName() string {
	if f.sessionName != "" {
		return f.sessionName
	}
	return "default"
}

func (f *fakeHerdrClient) ServerStatus(context.Context) (herdr.CoreInfo, error) {
	if !f.running {
		return herdr.CoreInfo{}, herdr.ErrUnavailable
	}
	return f.core, nil
}

func (f *fakeHerdrClient) ListTerminals(context.Context) ([]herdr.RawTerminal, error) {
	if !f.running {
		return nil, herdr.ErrUnavailable
	}
	return f.terminals, nil
}

func (f *fakeHerdrClient) GetTerminal(_ context.Context, addr string) (herdr.RawTerminal, error) {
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

func (f *fakeHerdrClient) ReadScrollback(_ context.Context, addr string, lines int) ([]string, error) {
	sb, ok := f.scrollback[addr]
	if !ok {
		return nil, herdr.ErrPaneNotFound
	}
	if len(sb) > lines {
		sb = sb[len(sb)-lines:]
	}
	return sb, nil
}

func (f *fakeHerdrClient) SendInput(context.Context, string, []byte) error {
	return nil
}

func (f *fakeHerdrClient) ResizeTerminal(context.Context, string, int, int) error {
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

var _ = Describe("Canonical tui:/core: addressing, hc 0.1.23+ input/cwd reconciliation, and OSC 7501 / I5 relay", func() {
	It("parses canonical tui:/core: identifiers within 128 chars, preserves legacy bare lookup, and rejects unsafe or overlong IDs", func() {
		pTUI, err := herdr.ParsePaneID("tui:rk-aquarium:w1:p1")
		Expect(err).NotTo(HaveOccurred())
		Expect(pTUI.Runtime).To(Equal(herdr.RuntimeTUI))
		Expect(pTUI.SessionName).To(Equal("rk-aquarium"))
		Expect(pTUI.LocalPaneID).To(Equal("w1:p1"))
		Expect(pTUI.LegacyBare).To(BeFalse())

		pCore, err := herdr.ParsePaneID("core:default:t3")
		Expect(err).NotTo(HaveOccurred())
		Expect(pCore.Runtime).To(Equal(herdr.RuntimeCore))
		Expect(pCore.SessionName).To(Equal("default"))
		Expect(pCore.LocalPaneID).To(Equal("t3"))
		Expect(pCore.LegacyBare).To(BeFalse())

		pBare, err := herdr.ParsePaneID("t3")
		Expect(err).NotTo(HaveOccurred())
		Expect(pBare.Runtime).To(Equal(herdr.RuntimeCore))
		Expect(pBare.LocalPaneID).To(Equal("t3"))
		Expect(pBare.LegacyBare).To(BeTrue())

		rt, sess, ws, err := herdr.ParseWorkspaceID("tui:rk-product:w2")
		Expect(err).NotTo(HaveOccurred())
		Expect(rt).To(Equal(herdr.RuntimeTUI))
		Expect(sess).To(Equal("rk-product"))
		Expect(ws).To(Equal("w2"))

		for _, bad := range []string{
			"",
			"-flag",
			"tui:-bad:w1:p1",
			"tui:rk-aquarium:-p1",
			"core:default:w1:p1",
			"unknown:default:t3",
			"tui:rk-aquarium/escape:w1:p1",
			"tui:rk-aquarium:" + strings.Repeat("p", 120),
		} {
			_, badErr := herdr.ParsePaneID(bad)
			Expect(badErr).To(HaveOccurred(), "expected rejection for %q", bad)
		}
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
		router := herdr.NewRuntimeRouter(nil, bridge)

		sessions, err := router.ListSessions(context.Background(), "")
		Expect(err).NotTo(HaveOccurred())
		Expect(sessions).To(HaveLen(1))
		Expect(sessions[0].SessionID).To(Equal("core:default"))
		Expect(sessions[0].SessionName).To(Equal("default"))
		Expect(sessions[0].WorkspaceCount).To(Equal(2))
		Expect(sessions[0].PaneCount).To(Equal(2))

		workspaces, err := router.ListWorkspaces(context.Background(), herdr.WorkspaceFilter{})
		Expect(err).NotTo(HaveOccurred())
		Expect(workspaces).To(HaveLen(2))
		Expect(workspaces[1].WorkspaceID).To(HavePrefix("core:default:ws_"))
		Expect(workspaces[1].RepoRoot).To(Equal("/Users/example/src/project"))

		// Both t1 (even outside Git) and t3 (using foreground.cwd) are bridged natively.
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

		// Both canonical core:default:t3 and legacy bare t3 resolve identically on read lookup (tether advisory check).
		byCanon, err := router.GetPane(context.Background(), "core:default:t3", nil)
		Expect(err).NotTo(HaveOccurred())
		byBare, err := router.GetPane(context.Background(), "t3", nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(byBare.PaneID).To(Equal("core:default:t3"))
		Expect(byBare.PaneGeneration).To(Equal(byCanon.PaneGeneration))

		// Unsupported CLI resize on core:* returns ErrTargetIncompatible.
		Expect(router.ResizePane(context.Background(), "core:default:t3", 120, 40)).To(MatchError(herdr.ErrTargetIncompatible))

		// Reading snapshot updates OSC 7501 state when escape sequences appear in scrollback.
		snap, lines, err := router.ReadPaneSnapshot(context.Background(), "core:default:t3", 50, nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(lines).To(HaveLen(2))
		Expect(snap.OSC7501.State).To(Equal("done"))
	})
})
