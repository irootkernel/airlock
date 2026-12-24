package herdr_test

import (
	"context"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"airlock/internal/herdr"
)

type memTUIClient struct {
	sessions          []herdr.TUISessionEntry
	snapshots         map[string]herdr.TUISessionSnapshot
	scrollback        map[string][]string
	sent              []string
	resizes           []string
	resizeUnsupported map[string]bool
}

func (m *memTUIClient) ListSessions(context.Context) ([]herdr.TUISessionEntry, error) {
	if len(m.sessions) == 0 {
		return nil, herdr.ErrUnavailable
	}
	out := make([]herdr.TUISessionEntry, len(m.sessions))
	copy(out, m.sessions)
	return out, nil
}

func (m *memTUIClient) Snapshot(_ context.Context, sessionName string) (herdr.TUISessionSnapshot, error) {
	snap, ok := m.snapshots[sessionName]
	if !ok {
		return herdr.TUISessionSnapshot{}, herdr.ErrSessionNotFound
	}
	return snap, nil
}

func (m *memTUIClient) ReadScrollback(_ context.Context, sessionName, localPaneID string, lines int) ([]string, error) {
	sb, ok := m.scrollback[sessionName+"/"+localPaneID]
	if !ok {
		return nil, herdr.ErrPaneNotFound
	}
	if len(sb) > lines {
		sb = sb[len(sb)-lines:]
	}
	return append([]string(nil), sb...), nil
}

func (m *memTUIClient) SendInput(_ context.Context, sessionName, localPaneID string, data []byte) error {
	for _, seg := range herdr.TokenizeTerminalInput(data) {
		if seg.Text != "" {
			m.sent = append(m.sent, sessionName+":"+localPaneID+":text:"+seg.Text)
		}
		for _, k := range seg.Keys {
			m.sent = append(m.sent, sessionName+":"+localPaneID+":key:"+k)
		}
	}
	return nil
}

func (m *memTUIClient) ResizePane(_ context.Context, sessionName, localPaneID string, _, _ int) error {
	if m.resizeUnsupported[sessionName] {
		return herdr.ErrTargetIncompatible
	}
	m.resizes = append(m.resizes, sessionName+":"+localPaneID)
	return nil
}

func (m *memTUIClient) CreatePane(context.Context, herdr.TUICreateRequest) (string, error) {
	return "", herdr.ErrTargetIncompatible
}

var _ = Describe("Non-destructive herdr-tui (0.9.5+) multi-session adapter & dual-runtime RuntimeRouter", func() {
	It("disambiguates colliding local w1/w1:t1/w1:p1 IDs across rk-aquarium and rk-product, derives worktree Gul §7.3 refs, refines AgentStatus + OSC 7501, and merges with herdr-core", func() {
		fixedNow := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)

		tuiClient := &memTUIClient{
			sessions: []herdr.TUISessionEntry{
				{Name: "rk-aquarium", Running: true, PID: 41200, Version: "0.9.5", Protocol: 22},
				{Name: "rk-product", Running: true, PID: 41288, Version: "0.9.5", Protocol: 22},
			},
			snapshots: map[string]herdr.TUISessionSnapshot{
				"rk-aquarium": {
					Workspaces: []herdr.TUIWorkspaceInfo{
						{
							ID:   "w1",
							Name: "airlock",
							Worktree: &herdr.TUIWorktreeInfo{
								RepoRoot:     "/Users/example/src/project",
								CheckoutPath: "/Users/example/src/project",
							},
						},
					},
					Tabs: []herdr.TUITabInfo{
						{ID: "w1:t1", WorkspaceID: "w1", Name: "main", Focused: true, PaneIDs: []string{"w1:p1"}},
					},
					Panes: []herdr.TUIPaneInfo{
						{
							ID:              "w1:p1",
							WorkspaceID:     "w1",
							TabID:           "w1:t1",
							Name:            "claude-worker",
							Cwd:             "/Users/example/src/project/old",
							ForegroundCwd:   "/Users/example/src/project",
							Agent:           "claude",
							AgentStatus:     herdr.TUIAgentStatus{Present: true, State: "blocked", Kind: "permission", Msg: "allow bash?"},
							AgentSessionKey: "ag_sess_01",
						},
					},
				},
				"rk-product": {
					Workspaces: []herdr.TUIWorkspaceInfo{
						{
							ID:   "w1",
							Name: "product-wt",
							Worktree: &herdr.TUIWorktreeInfo{
								RepoRoot:     "/Users/example/src/product",
								CheckoutPath: "/Users/example/src/product-wt1",
							},
						},
					},
					Tabs: []herdr.TUITabInfo{
						{ID: "w1:t1", WorkspaceID: "w1", Name: "dev", Focused: false, PaneIDs: []string{"w1:p1"}},
					},
					Panes: []herdr.TUIPaneInfo{
						{
							ID:              "w1:p1",
							WorkspaceID:     "w1",
							TabID:           "w1:t1",
							Name:            "codex-reviewer",
							Cwd:             "/Users/example/src/product-wt1",
							Agent:           "codex",
							AgentStatus:     herdr.TUIAgentStatus{Present: true, State: "working"},
							AgentSessionKey: "ag_sess_02",
						},
					},
				},
			},
			scrollback: map[string][]string{
				"rk-aquarium/w1:p1": {"checking...", "\x1b]7501;state=done:app=claude:msg=approved\x07"},
			},
			resizeUnsupported: map[string]bool{
				"rk-product": true,
			},
		}

		coreClient := &fakeHerdrClient{
			running: true,
			core:    herdr.CoreInfo{ID: "core_default", PID: 12345, Version: "0.1.23"},
			terminals: []herdr.RawTerminal{
				{
					Address:          "t3",
					Name:             "bg-worker",
					State:            "live",
					CreatedMs:        1798000000000,
					ProgramStartedMs: 1798000000500,
					Cwd:              "/Users/example/src/project",
				},
			},
		}

		identityRealpath := func(p string) (string, error) { return p, nil }
		tuiBridge := herdr.NewTUIBridge(tuiClient, nil, identityRealpath, func() time.Time { return fixedNow })
		tuiBridge.GitResolver = nil // exercise direct WorkspaceInfo.worktree -> Gul §7.3 fallback
		coreBridge := herdr.NewBridge(coreClient, staticGitResolver{}, identityRealpath, func() time.Time { return fixedNow })
		router := herdr.NewRuntimeRouter(tuiBridge, coreBridge)

		sessions, err := router.ListSessions(context.Background(), "")
		Expect(err).NotTo(HaveOccurred())
		Expect(sessions).To(HaveLen(3))
		Expect(sessions[0].SessionID).To(Equal("tui:rk-aquarium"))
		Expect(sessions[1].SessionID).To(Equal("tui:rk-product"))
		Expect(sessions[2].SessionID).To(Equal("core:default"))

		workspaces, err := router.ListWorkspaces(context.Background(), herdr.WorkspaceFilter{Runtime: herdr.RuntimeTUI})
		Expect(err).NotTo(HaveOccurred())
		Expect(workspaces).To(HaveLen(2))
		Expect(workspaces[0].WorkspaceID).To(Equal("tui:rk-aquarium:w1"))
		Expect(workspaces[0].IsLinkedWorktree).To(BeFalse())
		Expect(workspaces[0].Tabs).To(HaveLen(1))
		Expect(workspaces[0].Tabs[0].TabID).To(Equal("tui:rk-aquarium:w1:t1"))
		Expect(workspaces[0].ContextRefs).To(Equal([]string{
			"aq:git:repo:def1d916fe498a7319bc673ab7ab69b8e31e6404cdaa56222bd5ea613a920ac4",
			"aq:git:worktree:af0505fdc612ecfe26f0a012a3955d641b8851a8f20eec2173e04537937331b1",
		}))
		Expect(workspaces[1].WorkspaceID).To(Equal("tui:rk-product:w1"))
		Expect(workspaces[1].IsLinkedWorktree).To(BeTrue())

		// Colliding local w1:p1 panes resolve independently without collision.
		aqPane, err := router.GetPane(context.Background(), "tui:rk-aquarium:w1:p1", nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(aqPane.Name).To(Equal("claude-worker"))
		Expect(aqPane.OSC7501.State).To(Equal("blocked"))
		Expect(aqPane.OSC7501.Kind).To(Equal("permission"))
		Expect(*aqPane.TabID).To(Equal("tui:rk-aquarium:w1:t1"))

		prodPane, err := router.GetPane(context.Background(), "tui:rk-product:w1:p1", nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(prodPane.Name).To(Equal("codex-reviewer"))
		Expect(prodPane.PaneGeneration).NotTo(Equal(aqPane.PaneGeneration))

		// Scrollback watch refines OSC 7501 state when newer escape sequence is observed.
		snapPane, lines, err := router.ReadPaneSnapshot(context.Background(), "tui:rk-aquarium:w1:p1", 50, nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(lines).To(HaveLen(2))
		Expect(snapPane.OSC7501.State).To(Equal("done"))

		// Input relay sends literal UTF-8 without trailing Enter, and translates control/arrow keys.
		Expect(router.SendInput(context.Background(), "tui:rk-aquarium:w1:p1", []byte("ls -la"))).To(Succeed())
		Expect(router.SendInput(context.Background(), "tui:rk-aquarium:w1:p1", []byte("\x1b[A\r\x03"))).To(Succeed())
		Expect(tuiClient.sent).To(Equal([]string{
			"rk-aquarium:w1:p1:text:ls -la",
			"rk-aquarium:w1:p1:key:up",
			"rk-aquarium:w1:p1:key:enter",
			"rk-aquarium:w1:p1:key:ctrl+c",
		}))

		// Resize succeeds when takeover control is supported, and returns ErrTargetIncompatible when constrained.
		Expect(router.ResizePane(context.Background(), "tui:rk-aquarium:w1:p1", 120, 40)).To(Succeed())
		Expect(tuiClient.resizes).To(Equal([]string{"rk-aquarium:w1:p1"}))
		Expect(router.ResizePane(context.Background(), "tui:rk-product:w1:p1", 120, 40)).To(MatchError(herdr.ErrTargetIncompatible))
	})
})
