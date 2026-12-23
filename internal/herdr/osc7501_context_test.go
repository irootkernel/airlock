package herdr_test

import (
	"context"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"airlock/internal/herdr"
)

type fakeHerdrClient struct {
	core       herdr.CoreInfo
	running    bool
	terminals  []herdr.RawTerminal
	scrollback map[string][]string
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
	return nil
}

type staticGitResolver struct {
	refs map[string][]string
}

func (s staticGitResolver) ResolveGitRefs(_ context.Context, cwd string) []string {
	return s.refs[cwd]
}

var _ = Describe("OSC 7501 state machine and Gul §7.3 I5 context_refs vectors", func() {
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

	It("projects scoped panes with observation-only OSC 7501 and I5 refs without granting visibility to unscoped panes emitting OSC 7501", func() {
		fixedNow := time.Date(2026, 12, 23, 2, 0, 0, 0, time.UTC)
		client := &fakeHerdrClient{
			running: true,
			core:    herdr.CoreInfo{ID: "core_default", PID: 12345, Version: "0.1.22"},
			terminals: []herdr.RawTerminal{
				{
					Address:          "t1",
					Name:             "unscoped-personal-shell",
					State:            "live",
					CreatedMs:        1798000000000,
					ProgramStartedMs: 1798000000100,
					Cwd:              "/Users/example/personal",
					Status:           &herdr.RawStatus{State: "blocked", App: "claude", Msg: "spoofed"},
				},
				{
					Address:          "t3",
					Name:             "worker-1",
					State:            "live",
					CreatedMs:        1798000000000,
					ProgramStartedMs: 1798000000500,
					Cwd:              "/Users/example/src/project",
					Status:           &herdr.RawStatus{State: "blocked", Kind: "permission", App: "claude", Msg: "awaiting approval"},
					Labels: map[string]string{
						"subagent_pane": "1",
						"aq_context":    "aq:aquarium:epic:EPIC-003,BAD_REF_DROPPED",
					},
				},
			},
			scrollback: map[string][]string{
				"t3": {"prompt?", "\x1b]7501;state=done:app=claude:msg=finished\x1b\\"},
			},
		}

		gitRes := staticGitResolver{
			refs: map[string][]string{
				"/Users/example/src/project": {
					herdr.FormatGitRepoRef("/Users/example/src/project/.git"),
					herdr.FormatGitWorktreeRef("/Users/example/src/project"),
				},
			},
		}
		identityRealpath := func(p string) (string, error) { return p, nil }
		bridge := herdr.NewBridge(client, gitRes, identityRealpath, func() time.Time { return fixedNow })

		sessions, err := bridge.ListSessions(context.Background(), []string{"/Users/example/src/project"})
		Expect(err).NotTo(HaveOccurred())
		Expect(sessions).To(HaveLen(1))
		Expect(sessions[0].PaneCount).To(Equal(1))

		panes, err := bridge.ListPanes(context.Background(), []string{"/Users/example/src/project"}, "aq:aquarium:epic:EPIC-003", "blocked", nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(panes).To(HaveLen(1))
		Expect(panes[0].PaneID).To(Equal("t3"))
		Expect(panes[0].ContextRefs).To(Equal([]string{
			"aq:git:repo:def1d916fe498a7319bc673ab7ab69b8e31e6404cdaa56222bd5ea613a920ac4",
			"aq:git:worktree:af0505fdc612ecfe26f0a012a3955d641b8851a8f20eec2173e04537937331b1",
			"aq:aquarium:epic:EPIC-003",
		}))

		// Unscoped t1 must return ErrPaneNotFound despite having OSC 7501 status metadata.
		_, err = bridge.GetPane(context.Background(), "t1", []string{"/Users/example/src/project"}, nil)
		Expect(err).To(MatchError(herdr.ErrPaneNotFound))

		// Reading snapshot updates OSC 7501 state when escape sequences appear in scrollback.
		snap, lines, err := bridge.ReadPaneSnapshot(context.Background(), "t3", []string{"/Users/example/src/project"}, 50, nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(lines).To(HaveLen(2))
		Expect(snap.OSC7501.State).To(Equal("done"))
	})
})
