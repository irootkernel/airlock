package herdr

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// TUIBridge implements RuntimeBackend for non-destructive herdr-tui (herdr 0.9.5+, protocol 22) sessions, workspaces, tabs, and panes.
type TUIBridge struct {
	Client      TUIClient
	GitResolver GitRefResolver
	Realpath    RealpathFunc
	Now         func() time.Time

	mu        sync.Mutex
	oscStates map[paneStatusKey]OSC7501Status
}

// NewTUIBridge constructs a herdr-tui adapter with sensible defaults.
func NewTUIBridge(client TUIClient, gitResolver GitRefResolver, realpath RealpathFunc, now func() time.Time) *TUIBridge {
	if realpath == nil {
		realpath = DefaultRealpath
	}
	if now == nil {
		now = time.Now
	}
	if client == nil {
		client = NewTUIExecClient(nil, nil)
	}
	if gitResolver == nil {
		gitResolver = NewCachedExecGitRefResolver(realpath, nil)
	}
	return &TUIBridge{
		Client:      client,
		GitResolver: gitResolver,
		Realpath:    realpath,
		Now:         now,
		oscStates:   make(map[paneStatusKey]OSC7501Status),
	}
}

// NewDefaultRuntimeRouter wires both non-destructive herdr-tui (AIRLOCK_HERDR_BIN / herdr) and herdr-core (AIRLOCK_HC_BIN / hc) backends.
func NewDefaultRuntimeRouter(
	getenv func(string) string,
	environ func() []string,
	now func() time.Time,
) *RuntimeRouter {
	gitRes := NewCachedExecGitRefResolver(nil, environ)
	tui := NewTUIBridge(NewTUIExecClient(getenv, environ), gitRes, nil, now)
	core := NewBridge(NewExecClient(getenv, environ), gitRes, nil, now)
	return NewRuntimeRouter(tui, core)
}

// RuntimeName returns RuntimeTUI ("herdr-tui").
func (b *TUIBridge) RuntimeName() string {
	return RuntimeTUI
}

func (b *TUIBridge) canonicalOrClean(p string) string {
	if p == "" {
		return ""
	}
	if resolved, err := b.Realpath(p); err == nil && resolved != "" {
		return resolved
	}
	return filepath.Clean(p)
}

type projectedTUISession struct {
	session    SessionSummary
	workspaces []WorkspaceSummary
	panes      []PaneSummary
}

func (b *TUIBridge) projectSession(
	ctx context.Context,
	entry TUISessionEntry,
	snap TUISessionSnapshot,
	leaseLookup LeaseLookupFunc,
) projectedTUISession {
	sessionID := FormatSessionID(RuntimeTUI, entry.Name)

	// Index agents by local pane_id.
	agentByPane := make(map[string]TUIAgentInfo, len(snap.Agents))
	for _, ag := range snap.Agents {
		if ag.PaneID != "" {
			agentByPane[ag.PaneID] = ag
		}
	}

	// Index tabs and pane->tab membership.
	paneToTab := make(map[string]string, len(snap.Panes))
	tabsByWS := make(map[string][]TUITabInfo, len(snap.Workspaces))
	tabWorkspace := make(map[string]string, len(snap.Tabs))
	for _, tab := range snap.Tabs {
		tid := tab.EffectiveID()
		if !IsValidLocalSubID(tid) {
			continue
		}
		wsID := tab.WorkspaceID
		if wsID == "" {
			if pfx, _, ok := strings.Cut(tid, ":"); ok {
				wsID = pfx
			}
		}
		tabWorkspace[tid] = wsID
		tabsByWS[wsID] = append(tabsByWS[wsID], tab)
		for _, pid := range tab.PaneIDs {
			if pid != "" {
				paneToTab[pid] = tid
			}
		}
	}

	// Count panes per workspace and per tab.
	validPanes := make([]TUIPaneInfo, 0, len(snap.Panes))
	paneCountByWS := make(map[string]int, len(snap.Workspaces))
	paneCountByTab := make(map[string]int, len(snap.Tabs))
	for _, p := range snap.Panes {
		pid := p.EffectiveID()
		if !IsValidLocalSubID(pid) {
			continue
		}
		if p.TabID == "" {
			p.TabID = paneToTab[pid]
		}
		if p.WorkspaceID == "" {
			if p.TabID != "" && tabWorkspace[p.TabID] != "" {
				p.WorkspaceID = tabWorkspace[p.TabID]
			} else if pfx, _, ok := strings.Cut(pid, ":"); ok {
				p.WorkspaceID = pfx
			}
		}
		p.ID = pid
		validPanes = append(validPanes, p)
		if p.WorkspaceID != "" {
			paneCountByWS[p.WorkspaceID]++
		}
		if p.TabID != "" {
			paneCountByTab[p.TabID]++
		}
	}

	// Project workspaces and derive worktree Git refs.
	wsByLocalID := make(map[string]WorkspaceSummary, len(snap.Workspaces))
	workspaces := make([]WorkspaceSummary, 0, len(snap.Workspaces))
	for _, w := range snap.Workspaces {
		localWS := w.EffectiveID()
		if !IsValidSimpleSegment(localWS) {
			continue
		}
		wsSummary := b.projectWorkspace(ctx, entry.Name, sessionID, w, tabsByWS[localWS], paneCountByWS[localWS], paneCountByTab)
		wsByLocalID[localWS] = wsSummary
		workspaces = append(workspaces, wsSummary)
	}

	// Synthesize fallback workspace entries if a pane references an unlisted workspace ID.
	for _, p := range validPanes {
		if p.WorkspaceID != "" && IsValidSimpleSegment(p.WorkspaceID) {
			if _, exists := wsByLocalID[p.WorkspaceID]; !exists {
				synth := b.projectWorkspace(
					ctx,
					entry.Name,
					sessionID,
					TUIWorkspaceInfo{ID: p.WorkspaceID, Name: p.WorkspaceID, Cwd: p.Cwd},
					tabsByWS[p.WorkspaceID],
					paneCountByWS[p.WorkspaceID],
					paneCountByTab,
				)
				wsByLocalID[p.WorkspaceID] = synth
				workspaces = append(workspaces, synth)
			}
		}
	}

	panes := make([]PaneSummary, 0, len(validPanes))
	for _, p := range validPanes {
		wsSummary := wsByLocalID[p.WorkspaceID]
		ag, hasAgent := agentByPane[p.ID]
		var agPtr *TUIAgentInfo
		if hasAgent {
			agCopy := ag
			agPtr = &agCopy
		}
		panes = append(panes, b.projectPane(ctx, entry.Name, sessionID, p, wsSummary, agPtr, leaseLookup))
	}

	return projectedTUISession{
		session: SessionSummary{
			SessionID:      sessionID,
			SessionName:    entry.Name,
			Runtime:        RuntimeTUI,
			Version:        entry.Version,
			PID:            entry.PID,
			WorkspaceCount: len(workspaces),
			PaneCount:      len(panes),
		},
		workspaces: workspaces,
		panes:      panes,
	}
}

func (b *TUIBridge) projectWorkspace(
	ctx context.Context,
	sessionName string,
	sessionID string,
	w TUIWorkspaceInfo,
	rawTabs []TUITabInfo,
	paneCount int,
	paneCountByTab map[string]int,
) WorkspaceSummary {
	localWS := w.EffectiveID()
	wsID := FormatWorkspaceID(RuntimeTUI, sessionName, localWS)

	var (
		wsCwd    = w.Cwd
		repoRoot string
		isLinked bool
		refs     []string
	)
	if w.Worktree != nil {
		if w.Worktree.CheckoutPath != "" {
			wsCwd = w.Worktree.CheckoutPath
		} else if wsCwd == "" && w.Worktree.RepoRoot != "" {
			wsCwd = w.Worktree.RepoRoot
		}
		repoRoot = w.Worktree.RepoRoot
		isLinked = w.Worktree.IsLinkedWorktree || w.Worktree.Linked
		if !isLinked && repoRoot != "" && w.Worktree.CheckoutPath != "" {
			if b.canonicalOrClean(repoRoot) != b.canonicalOrClean(w.Worktree.CheckoutPath) {
				isLinked = true
			}
		}
	}

	if b.GitResolver != nil && wsCwd != "" {
		gitInfo := resolveGitWorkspaceHelper(ctx, b.GitResolver, wsCwd)
		if len(gitInfo.Refs) > 0 {
			refs = append(refs, gitInfo.Refs...)
		}
		if repoRoot == "" && gitInfo.RepoRoot != "" {
			repoRoot = gitInfo.RepoRoot
			isLinked = gitInfo.IsLinkedWorktree
		}
	}
	if len(refs) == 0 && w.Worktree != nil && (w.Worktree.RepoRoot != "" || w.Worktree.CheckoutPath != "" || w.Worktree.GitCommonDir != "") {
		commonDir := w.Worktree.GitCommonDir
		if commonDir == "" && w.Worktree.RepoRoot != "" {
			commonDir = filepath.Join(b.canonicalOrClean(w.Worktree.RepoRoot), ".git")
		} else if commonDir != "" {
			commonDir = b.canonicalOrClean(commonDir)
		}
		if commonDir != "" {
			refs = append(refs, FormatGitRepoRef(commonDir))
		}
		checkout := w.Worktree.CheckoutPath
		if checkout == "" {
			checkout = w.Worktree.RepoRoot
		}
		if checkout != "" {
			refs = append(refs, FormatGitWorktreeRef(b.canonicalOrClean(checkout)))
		}
	}

	tabs := make([]TabSummary, 0, len(rawTabs))
	for _, t := range rawTabs {
		localTab := t.EffectiveID()
		if !IsValidLocalSubID(localTab) {
			continue
		}
		tabName := t.EffectiveName()
		if tabName == "" {
			tabName = localTab
		}
		tabs = append(tabs, TabSummary{
			TabID:      FormatTabID(sessionName, localTab),
			LocalTabID: localTab,
			Name:       tabName,
			Focused:    t.Focused || t.Active,
			PaneCount:  paneCountByTab[localTab],
		})
	}

	name := w.Name
	if name == "" {
		if wsCwd != "" {
			name = filepath.Base(wsCwd)
		} else {
			name = localWS
		}
	}

	cleanRefs := DeduplicateValidContextRefs(refs)
	if cleanRefs == nil {
		cleanRefs = []string{}
	}

	return WorkspaceSummary{
		WorkspaceID:      wsID,
		LocalWorkspaceID: localWS,
		SessionID:        sessionID,
		Runtime:          RuntimeTUI,
		Name:             name,
		Cwd:              wsCwd,
		RepoRoot:         repoRoot,
		IsLinkedWorktree: isLinked,
		PaneCount:        paneCount,
		Tabs:             tabs,
		ContextRefs:      cleanRefs,
	}
}

func (b *TUIBridge) projectPane(
	ctx context.Context,
	sessionName string,
	sessionID string,
	p TUIPaneInfo,
	ws WorkspaceSummary,
	ag *TUIAgentInfo,
	leaseLookup LeaseLookupFunc,
) PaneSummary {
	localPaneID := p.EffectiveID()
	canonicalPaneID := FormatPaneID(RuntimeTUI, sessionName, localPaneID)

	effCwd := p.ForegroundCwd
	if effCwd == "" {
		effCwd = p.Cwd
	}
	if effCwd == "" {
		effCwd = ws.Cwd
	}
	if effCwd == "" {
		effCwd = ws.RepoRoot
	}

	sessionKey := p.EffectiveSessionKey()
	if sessionKey == "" && ag != nil {
		if ag.AgentSessionKey != "" {
			sessionKey = ag.AgentSessionKey
		} else {
			sessionKey = ag.SessionKey
		}
	}
	gen := ComputeTUIPaneGeneration(sessionName, localPaneID, sessionKey)
	key := paneStatusKey{paneID: canonicalPaneID, generation: gen}
	now := b.Now()

	rawStatus := deriveTUIRawOSCStatus(p, ag)
	var osc OSC7501Status
	b.mu.Lock()
	prev, hadPrev := b.oscStates[key]
	if rawStatus != nil {
		candidate := NormalizeRawOSC7501(rawStatus, now)
		if hadPrev && prev.State == candidate.State && prev.Kind == candidate.Kind && prev.App == candidate.App && prev.ID == candidate.ID && prev.Msg == candidate.Msg {
			osc = prev
		} else if hadPrev && prev.State != "unknown" && candidate.State == "unknown" {
			// Preserve richer OSC 7501 state observed directly in scrollback when snapshot reports unknown.
			osc = prev
		} else {
			b.oscStates[key] = candidate
			osc = candidate
		}
	} else if hadPrev {
		osc = prev
	} else {
		osc = DefaultOSC7501Status(now)
		b.oscStates[key] = osc
	}
	b.mu.Unlock()

	var tabIDPtr *string
	if p.TabID != "" && IsValidLocalSubID(p.TabID) {
		tid := FormatTabID(sessionName, p.TabID)
		tabIDPtr = &tid
	}

	wsID := ws.WorkspaceID
	if wsID == "" && IsValidSimpleSegment(p.WorkspaceID) {
		wsID = FormatWorkspaceID(RuntimeTUI, sessionName, p.WorkspaceID)
	}

	var candidateRefs []string
	if b.GitResolver != nil && effCwd != "" {
		resolved := b.GitResolver.ResolveGitRefs(ctx, effCwd)
		if len(resolved) > 0 {
			candidateRefs = append(candidateRefs, resolved...)
		}
	}
	if len(candidateRefs) == 0 && len(ws.ContextRefs) > 0 {
		if effCwd == "" || isSameOrSubpath(b.canonicalOrClean(effCwd), b.canonicalOrClean(ws.Cwd)) || isSameOrSubpath(b.canonicalOrClean(effCwd), b.canonicalOrClean(ws.RepoRoot)) {
			candidateRefs = append(candidateRefs, ws.ContextRefs...)
		}
	}
	candidateRefs = append(candidateRefs, p.ContextRefs...)
	if len(p.Labels) > 0 {
		keys := make([]string, 0, len(p.Labels))
		for k := range p.Labels {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			val := strings.TrimSpace(p.Labels[k])
			if strings.HasPrefix(val, "{") {
				candidateRefs = append(candidateRefs, ParseAquariumContextEnv(val)...)
			} else {
				candidateRefs = append(candidateRefs, splitCandidateRefs(val)...)
			}
			if IsValidContextRef(k) {
				candidateRefs = append(candidateRefs, k)
			}
		}
	}
	refs := DeduplicateValidContextRefs(candidateRefs)
	if refs == nil {
		refs = []string{}
	}

	lifecycle := p.Lifecycle
	if lifecycle == "" {
		lifecycle = p.State
	}
	if lifecycle != "live" && lifecycle != "finished" {
		lifecycle = "live"
	}

	name := p.EffectiveName()
	if name == "" {
		name = localPaneID
	}

	var takeover TakeoverState
	if leaseLookup != nil {
		takeover = leaseLookup(canonicalPaneID, gen)
	}

	return PaneSummary{
		PaneID:         canonicalPaneID,
		LocalPaneID:    localPaneID,
		Runtime:        RuntimeTUI,
		SessionID:      sessionID,
		WorkspaceID:    wsID,
		TabID:          tabIDPtr,
		PaneGeneration: gen,
		Name:           name,
		Cwd:            effCwd,
		Lifecycle:      lifecycle,
		OSC7501:        osc,
		ContextRefs:    refs,
		Takeover:       takeover,
	}
}

func isSameOrSubpath(path, base string) bool {
	if path == "" || base == "" {
		return false
	}
	if base == "/" {
		return strings.HasPrefix(path, "/")
	}
	return path == base || strings.HasPrefix(path, base+"/")
}

func deriveTUIRawOSCStatus(p TUIPaneInfo, ag *TUIAgentInfo) *RawStatus {
	var (
		hasStatus bool
		state     string
		kind      string
		app       = p.Agent
		id        string
		msg       string
	)
	if p.AgentStatus.Present {
		hasStatus = true
		state = p.AgentStatus.State
		kind = p.AgentStatus.Kind
		if p.AgentStatus.App != "" {
			app = p.AgentStatus.App
		}
		id = p.AgentStatus.ID
		msg = p.AgentStatus.Msg
	}
	if ag != nil {
		hasStatus = true
		if ag.Agent != "" {
			app = ag.Agent
		} else if ag.App != "" {
			app = ag.App
		}
		if ag.Status.Present && ag.Status.State != "" {
			state = ag.Status.State
			if ag.Status.Kind != "" {
				kind = ag.Status.Kind
			}
			if ag.Status.ID != "" {
				id = ag.Status.ID
			}
			if ag.Status.Msg != "" {
				msg = ag.Status.Msg
			}
		} else if ag.State != "" {
			state = strings.ToLower(strings.TrimSpace(ag.State))
		}
		if kind == "" {
			if ag.Kind != "" {
				kind = ag.Kind
			} else {
				kind = ag.BlockKind
			}
		}
		if id == "" {
			id = ag.ID
		}
		if msg == "" {
			if ag.Msg != "" {
				msg = ag.Msg
			} else if ag.Message != "" {
				msg = ag.Message
			} else {
				msg = ag.Reason
			}
		}
	}
	if !hasStatus && app == "" {
		return nil
	}
	return &RawStatus{
		State: state,
		Kind:  kind,
		App:   app,
		ID:    id,
		Msg:   msg,
	}
}

func (b *TUIBridge) collectAll(ctx context.Context, filterSessionName string, leaseLookup LeaseLookupFunc) ([]projectedTUISession, error) {
	entries, err := b.Client.ListSessions(ctx)
	if err != nil {
		return nil, ErrUnavailable
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name < entries[j].Name
	})

	var results []projectedTUISession
	for _, entry := range entries {
		if filterSessionName != "" && entry.Name != filterSessionName {
			continue
		}
		snap, snapErr := b.Client.Snapshot(ctx, entry.Name)
		if snapErr != nil {
			continue
		}
		results = append(results, b.projectSession(ctx, entry, snap, leaseLookup))
	}
	return results, nil
}

// ListSessions returns active named herdr-tui sessions with workspace and pane counts.
func (b *TUIBridge) ListSessions(ctx context.Context) ([]SessionSummary, error) {
	projected, err := b.collectAll(ctx, "", nil)
	if err != nil {
		return nil, err
	}
	if len(projected) == 0 {
		return nil, ErrUnavailable
	}
	out := make([]SessionSummary, 0, len(projected))
	for _, item := range projected {
		out = append(out, item.session)
	}
	return out, nil
}

// ListWorkspaces returns workspaces across active herdr-tui sessions (optionally filtered by sessionID).
func (b *TUIBridge) ListWorkspaces(ctx context.Context, filterSessionID string) ([]WorkspaceSummary, error) {
	var targetSession string
	if filterSessionID != "" {
		rt, sessName, err := ParseSessionID(filterSessionID)
		if err != nil || rt != RuntimeTUI {
			return []WorkspaceSummary{}, nil
		}
		targetSession = sessName
	}
	// Ensure runtime is reachable first even when targetSession does not match any active TUI session.
	allEntries, err := b.Client.ListSessions(ctx)
	if err != nil || len(allEntries) == 0 {
		return nil, ErrUnavailable
	}

	projected, err := b.collectAll(ctx, targetSession, nil)
	if err != nil {
		return nil, err
	}
	var out []WorkspaceSummary
	for _, item := range projected {
		out = append(out, item.workspaces...)
	}
	if out == nil {
		out = []WorkspaceSummary{}
	}
	return out, nil
}

// ListPanes returns panes across active herdr-tui sessions matching filter.
func (b *TUIBridge) ListPanes(ctx context.Context, filter PaneFilter, leaseLookup LeaseLookupFunc) ([]PaneSummary, error) {
	if filter.Runtime != "" && filter.Runtime != RuntimeTUI {
		return []PaneSummary{}, nil
	}
	var targetSession string
	if filter.SessionID != "" {
		rt, sessName, err := ParseSessionID(filter.SessionID)
		if err != nil || rt != RuntimeTUI {
			return []PaneSummary{}, nil
		}
		targetSession = sessName
	}
	if filter.WorkspaceID != "" {
		rt, sessName, _, err := ParseWorkspaceID(filter.WorkspaceID)
		if err != nil || rt != RuntimeTUI {
			return []PaneSummary{}, nil
		}
		if targetSession != "" && targetSession != sessName {
			return []PaneSummary{}, nil
		}
		targetSession = sessName
	}

	allEntries, err := b.Client.ListSessions(ctx)
	if err != nil || len(allEntries) == 0 {
		return nil, ErrUnavailable
	}

	projected, err := b.collectAll(ctx, targetSession, leaseLookup)
	if err != nil {
		return nil, err
	}

	out := make([]PaneSummary, 0, 8)
	activeKeys := make(map[paneStatusKey]struct{})
	for _, item := range projected {
		for _, p := range item.panes {
			activeKeys[paneStatusKey{paneID: p.PaneID, generation: p.PaneGeneration}] = struct{}{}
			if filter.WorkspaceID != "" && p.WorkspaceID != filter.WorkspaceID {
				continue
			}
			if filter.State != "" && p.OSC7501.State != filter.State {
				continue
			}
			if filter.ContextRef != "" && !slices.Contains(p.ContextRefs, filter.ContextRef) {
				continue
			}
			out = append(out, p)
		}
	}
	if targetSession == "" {
		b.pruneStaleOSCStates(activeKeys)
	}
	return out, nil
}

// GetPane fetches a single herdr-tui pane summary by canonical tui:<session>:<local_pane_id>.
func (b *TUIBridge) GetPane(ctx context.Context, parsed ParsedPaneID, leaseLookup LeaseLookupFunc) (PaneSummary, error) {
	if parsed.Runtime != RuntimeTUI || !IsValidSimpleSegment(parsed.SessionName) || !IsValidLocalSubID(parsed.LocalPaneID) {
		return PaneSummary{}, ErrPaneNotFound
	}
	entries, err := b.Client.ListSessions(ctx)
	if err != nil || len(entries) == 0 {
		return PaneSummary{}, ErrUnavailable
	}
	var matchedEntry *TUISessionEntry
	for i := range entries {
		if entries[i].Name == parsed.SessionName {
			matchedEntry = &entries[i]
			break
		}
	}
	if matchedEntry == nil {
		return PaneSummary{}, ErrPaneNotFound
	}
	snap, err := b.Client.Snapshot(ctx, matchedEntry.Name)
	if err != nil {
		return PaneSummary{}, ErrPaneNotFound
	}
	proj := b.projectSession(ctx, *matchedEntry, snap, leaseLookup)
	for _, p := range proj.panes {
		if p.LocalPaneID == parsed.LocalPaneID {
			return p, nil
		}
	}
	return PaneSummary{}, ErrPaneNotFound
}

// ReadPaneSnapshot fetches the pane summary and recent-unwrapped scrollback lines, refining OSC 7501 state if escape sequences appear.
func (b *TUIBridge) ReadPaneSnapshot(ctx context.Context, parsed ParsedPaneID, maxLines int, leaseLookup LeaseLookupFunc) (PaneSummary, []string, error) {
	summary, err := b.GetPane(ctx, parsed, leaseLookup)
	if err != nil {
		return PaneSummary{}, nil, err
	}
	lines, err := b.Client.ReadScrollback(ctx, parsed.SessionName, parsed.LocalPaneID, maxLines)
	if err != nil {
		return PaneSummary{}, nil, err
	}
	if len(lines) > 0 {
		joined := strings.Join(lines, "\n")
		seqs := ParseOSC7501Sequences(joined)
		if len(seqs) > 0 {
			last := seqs[len(seqs)-1]
			nextStatus := NormalizeRawOSC7501(&last, b.Now())
			key := paneStatusKey{paneID: summary.PaneID, generation: summary.PaneGeneration}
			b.mu.Lock()
			b.oscStates[key] = nextStatus
			b.mu.Unlock()
			summary.OSC7501 = nextStatus
		}
	}
	return summary, lines, nil
}

// SendInput relays takeover input bytes to the owning herdr-tui pane.
func (b *TUIBridge) SendInput(ctx context.Context, parsed ParsedPaneID, data []byte) error {
	if parsed.Runtime != RuntimeTUI || !IsValidSimpleSegment(parsed.SessionName) || !IsValidLocalSubID(parsed.LocalPaneID) {
		return ErrPaneNotFound
	}
	return b.Client.SendInput(ctx, parsed.SessionName, parsed.LocalPaneID, data)
}

// ResizePane relays takeover resize dimensions to herdr-tui or returns ErrTargetIncompatible.
func (b *TUIBridge) ResizePane(ctx context.Context, parsed ParsedPaneID, cols, rows int) error {
	if parsed.Runtime != RuntimeTUI || !IsValidSimpleSegment(parsed.SessionName) || !IsValidLocalSubID(parsed.LocalPaneID) {
		return ErrPaneNotFound
	}
	return b.Client.ResizePane(ctx, parsed.SessionName, parsed.LocalPaneID, cols, rows)
}

// CreatePane validates target anchors and working directory, then opens a new non-focused pane/tab/workspace in herdr-tui.
func (b *TUIBridge) CreatePane(ctx context.Context, params CreatePaneParams) (PaneSummary, error) {
	rt, sessName, err := ParseSessionID(params.SessionID)
	if err != nil || rt != RuntimeTUI {
		return PaneSummary{}, ErrInvalidSessionID
	}

	entries, err := b.Client.ListSessions(ctx)
	if err != nil || len(entries) == 0 {
		return PaneSummary{}, ErrUnavailable
	}
	var matchedEntry *TUISessionEntry
	for i := range entries {
		if entries[i].Name == sessName {
			matchedEntry = &entries[i]
			break
		}
	}
	if matchedEntry == nil {
		return PaneSummary{}, ErrSessionNotFound
	}

	mode := params.Mode
	if mode == "" {
		mode = "split-right"
	}
	switch mode {
	case "split-right", "split-down", "new-tab", "new-workspace":
	case "background":
		return PaneSummary{}, ErrTargetIncompatible
	default:
		return PaneSummary{}, fmt.Errorf("%w: unsupported mode %q", ErrInvalidTarget, mode)
	}

	if params.Cwd == "" && params.WorkspaceID == "" && params.TargetPaneID == "" {
		return PaneSummary{}, fmt.Errorf("%w: cwd inheritance requires target_pane_id or workspace_id", ErrInvalidTarget)
	}

	snapBefore, err := b.Client.Snapshot(ctx, sessName)
	if err != nil {
		return PaneSummary{}, ErrSessionNotFound
	}
	projBefore := b.projectSession(ctx, *matchedEntry, snapBefore, nil)

	existingLocalPanes := make(map[string]PaneSummary, len(projBefore.panes))
	for _, p := range projBefore.panes {
		existingLocalPanes[p.LocalPaneID] = p
	}
	existingWorkspaces := make(map[string]WorkspaceSummary, len(projBefore.workspaces))
	for _, ws := range projBefore.workspaces {
		existingWorkspaces[ws.WorkspaceID] = ws
	}

	var (
		anchorCwd        string
		localWorkspaceID string
		localTargetPane  string
	)

	if params.WorkspaceID != "" {
		wsRT, wsSess, localWS, wsErr := ParseWorkspaceID(params.WorkspaceID)
		if wsErr != nil {
			return PaneSummary{}, fmt.Errorf("%w: %v", ErrInvalidTarget, wsErr)
		}
		if wsRT != RuntimeTUI || wsSess != sessName {
			return PaneSummary{}, ErrWorkspaceNotFound
		}
		wsSummary, ok := existingWorkspaces[params.WorkspaceID]
		if !ok {
			return PaneSummary{}, ErrWorkspaceNotFound
		}
		localWorkspaceID = localWS
		anchorCwd = wsSummary.Cwd
		if anchorCwd == "" {
			anchorCwd = wsSummary.RepoRoot
		}
	}

	if params.TargetPaneID != "" {
		parsedTarget, pErr := ParsePaneID(params.TargetPaneID)
		if pErr != nil || parsedTarget.LegacyBare || parsedTarget.Runtime != RuntimeTUI || parsedTarget.SessionName != sessName {
			return PaneSummary{}, ErrPaneNotFound
		}
		targetPane, ok := existingLocalPanes[parsedTarget.LocalPaneID]
		if !ok {
			return PaneSummary{}, ErrPaneNotFound
		}
		if params.WorkspaceID != "" && targetPane.WorkspaceID != params.WorkspaceID {
			return PaneSummary{}, fmt.Errorf("%w: target_pane_id does not belong to workspace_id", ErrInvalidTarget)
		}
		localTargetPane = targetPane.LocalPaneID
		if localWorkspaceID == "" && targetPane.WorkspaceID != "" {
			_, _, localWS, wsErr := ParseWorkspaceID(targetPane.WorkspaceID)
			if wsErr == nil {
				localWorkspaceID = localWS
			}
		}
		if targetPane.Cwd != "" {
			anchorCwd = targetPane.Cwd
		}
	}

	switch mode {
	case "split-right", "split-down":
		if localTargetPane == "" {
			for _, p := range projBefore.panes {
				if params.WorkspaceID == "" || p.WorkspaceID == params.WorkspaceID {
					localTargetPane = p.LocalPaneID
					break
				}
			}
			if localTargetPane == "" {
				return PaneSummary{}, ErrTargetIncompatible
			}
		}
	case "new-tab":
		if localWorkspaceID == "" {
			if len(projBefore.workspaces) > 0 {
				localWorkspaceID = projBefore.workspaces[0].LocalWorkspaceID
			} else {
				return PaneSummary{}, ErrWorkspaceNotFound
			}
		}
	}

	rawCwd := params.Cwd
	if rawCwd == "" {
		rawCwd = anchorCwd
	}
	resolvedCwd, dirErr := ValidateExistingCanonicalDir(rawCwd, b.Realpath)
	if dirErr != nil {
		return PaneSummary{}, dirErr
	}
	if params.BeforeSpawn != nil {
		if err := params.BeforeSpawn(); err != nil {
			return PaneSummary{}, err
		}
	}

	createdLocalID, createErr := b.Client.CreatePane(ctx, TUICreateRequest{
		SessionName:      sessName,
		Mode:             mode,
		LocalWorkspaceID: localWorkspaceID,
		LocalTargetPane:  localTargetPane,
		Cwd:              resolvedCwd,
		Name:             params.Name,
		Command:          params.Command,
	})
	if createErr != nil {
		if errors.Is(createErr, ErrTargetIncompatible) || errors.Is(createErr, ErrUnavailable) {
			return PaneSummary{}, createErr
		}
		return PaneSummary{}, ErrUnavailable
	}

	snapAfter, err := b.Client.Snapshot(ctx, sessName)
	if err != nil {
		return PaneSummary{}, ErrUnavailable
	}
	projAfter := b.projectSession(ctx, *matchedEntry, snapAfter, nil)
	if createdLocalID != "" {
		for _, p := range projAfter.panes {
			if p.LocalPaneID == createdLocalID {
				return p, nil
			}
		}
	}
	for _, p := range projAfter.panes {
		if _, existed := existingLocalPanes[p.LocalPaneID]; !existed {
			return p, nil
		}
	}
	return PaneSummary{}, errors.New("created herdr-tui pane did not appear in post-creation snapshot")
}

func (b *TUIBridge) pruneStaleOSCStates(active map[paneStatusKey]struct{}) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for k := range b.oscStates {
		if _, ok := active[k]; !ok {
			delete(b.oscStates, k)
		}
	}
}
