package herdr

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

var agentPaneNameRe = regexp.MustCompile(`^c-[a-z0-9_-]+$`)

// SessionSummary describes a discovered herdr-core session for GET /api/v1/sessions.
type SessionSummary struct {
	SessionID      string `json:"session_id"`
	SessionName    string `json:"session_name"`
	Runtime        string `json:"runtime"`
	State          string `json:"state"`
	IsDefault      bool   `json:"is_default"`
	Deletable      bool   `json:"deletable"`
	Version        string `json:"version"`
	PID            int    `json:"pid"`
	WorkspaceCount int    `json:"workspace_count"`
	PaneCount      int    `json:"pane_count"`
	LivePanes      int    `json:"live_panes"`
	TotalPanes     int    `json:"total_panes"`
	SocketPath     string `json:"socket_path,omitempty"`
}

// TabSummary describes optional tab metadata on a workspace summary (empty for herdr-core).
type TabSummary struct {
	TabID      string `json:"tab_id"`
	LocalTabID string `json:"local_tab_id"`
	Name       string `json:"name"`
	Focused    bool   `json:"focused"`
	PaneCount  int    `json:"pane_count"`
}

// WorkspaceSummary describes a herdr-core directory/repo workspace grouping.
type WorkspaceSummary struct {
	WorkspaceID      string       `json:"workspace_id"`
	LocalWorkspaceID string       `json:"local_workspace_id"`
	SessionID        string       `json:"session_id"`
	Runtime          string       `json:"runtime"`
	Name             string       `json:"name"`
	Cwd              string       `json:"cwd"`
	RepoRoot         string       `json:"repo_root"`
	IsLinkedWorktree bool         `json:"is_linked_worktree"`
	PaneCount        int          `json:"pane_count"`
	Tabs             []TabSummary `json:"tabs"`
	ContextRefs      []string     `json:"context_refs"`
}

// TakeoverState summarizes whether an exclusive step-up writer lease currently locks a pane.
type TakeoverState struct {
	Locked    bool    `json:"locked"`
	LeaseID   *string `json:"lease_id"`
	ExpiresAt *string `json:"expires_at"`
}

// PaneSummary is the normative Gul I3 / airlock context pane projection (zero raw PTY output bytes).
type PaneSummary struct {
	PaneID         string        `json:"pane_id"`
	LocalPaneID    string        `json:"local_pane_id"`
	Runtime        string        `json:"runtime"`
	SessionID      string        `json:"session_id"`
	WorkspaceID    string        `json:"workspace_id"`
	TabID          *string       `json:"tab_id"`
	PaneGeneration uint64        `json:"pane_generation"`
	Name           string        `json:"name"`
	DisplayName    string        `json:"display_name,omitempty"`
	AgentPane      bool          `json:"agent_pane"`
	HerdrSpace     string        `json:"herdr_space,omitempty"`
	HerdrTab       string        `json:"herdr_tab,omitempty"`
	Cwd            string        `json:"cwd"`
	Lifecycle      string        `json:"lifecycle"`
	OSC7501        OSC7501Status `json:"osc7501"`
	ContextRefs    []string      `json:"context_refs"`
	Takeover       TakeoverState `json:"takeover"`
}

// LeaseLookupFunc returns the current takeover lock state for (paneID, paneGeneration).
type LeaseLookupFunc func(paneID string, paneGeneration uint64) TakeoverState

type paneStatusKey struct {
	paneID     string
	generation uint64
}

// Bridge implements RuntimeBackend for non-invasive multi-session herdr-core (hc 0.1.23+).
type Bridge struct {
	Client      Client
	GitResolver GitRefResolver
	Realpath    RealpathFunc
	Now         func() time.Time
	Getenv      func(string) string

	mu              sync.Mutex
	oscStates       map[paneStatusKey]OSC7501Status
	sessionMu       sync.Mutex
	sessionLocks    map[string]*sync.Mutex
	pendingStopPIDs map[string]int
}

// LockSession acquires the per-session serialization mutex and returns its unlock function.
func (b *Bridge) LockSession(name string) func() {
	return b.lockSession(name)
}

func (b *Bridge) getPendingStopPID(name string) int {
	b.sessionMu.Lock()
	defer b.sessionMu.Unlock()
	if b.pendingStopPIDs == nil {
		return 0
	}
	return b.pendingStopPIDs[name]
}

func (b *Bridge) setPendingStopPID(name string, pid int) {
	if pid <= 0 {
		return
	}
	b.sessionMu.Lock()
	if b.pendingStopPIDs == nil {
		b.pendingStopPIDs = make(map[string]int)
	}
	b.pendingStopPIDs[name] = pid
	b.sessionMu.Unlock()
}

func (b *Bridge) clearPendingStopPID(name string) {
	b.sessionMu.Lock()
	delete(b.pendingStopPIDs, name)
	b.sessionMu.Unlock()
}

func (b *Bridge) lockSession(name string) func() {
	b.sessionMu.Lock()
	if b.sessionLocks == nil {
		b.sessionLocks = make(map[string]*sync.Mutex)
	}
	l, ok := b.sessionLocks[name]
	if !ok {
		l = &sync.Mutex{}
		b.sessionLocks[name] = l
	}
	b.sessionMu.Unlock()
	l.Lock()
	return l.Unlock
}

// NewBridge constructs a herdr-core Bridge with sensible defaults.
func NewBridge(client Client, gitResolver GitRefResolver, realpath RealpathFunc, now func() time.Time) *Bridge {
	if realpath == nil {
		realpath = DefaultRealpath
	}
	if now == nil {
		now = time.Now
	}
	if client == nil {
		client = NewExecClient(nil, nil)
	}
	if gitResolver == nil {
		gitResolver = NewCachedExecGitRefResolver(realpath, nil)
	}
	return &Bridge{
		Client:      client,
		GitResolver: gitResolver,
		Realpath:    realpath,
		Now:         now,
		oscStates:   make(map[paneStatusKey]OSC7501Status),
	}
}

// RuntimeName returns RuntimeCore ("herdr-core").
func (b *Bridge) RuntimeName() string {
	return RuntimeCore
}

func (b *Bridge) getenvFunc() func(string) string {
	if b.Getenv != nil {
		return b.Getenv
	}
	if ec, ok := b.Client.(*ExecClient); ok && ec.Getenv != nil {
		return ec.Getenv
	}
	return os.Getenv
}

func verifySafeSessionDir(sessionDir string) (bool, error) {
	st, err := os.Lstat(sessionDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("%w: stat session directory: %v", ErrInvalidTarget, err)
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		return false, fmt.Errorf("%w: session directory %q is not a regular directory", ErrInvalidTarget, sessionDir)
	}
	statT, ok := st.Sys().(*syscall.Stat_t)
	if !ok || statT.Uid != uint32(os.Geteuid()) {
		return false, fmt.Errorf("%w: session directory %q owner UID mismatch", ErrInvalidTarget, sessionDir)
	}
	return true, nil
}

// CreateSession verifies the target session is stopped and safe, consumes the caller's one-time nonce,
// starts the daemon via SessionLifecycleClient, and waits for AF_UNIX readiness.
func (b *Bridge) CreateSession(ctx context.Context, params CreateSessionParams) (SessionSummary, error) {
	if !IsValidSessionName(params.SessionName) {
		return SessionSummary{}, fmt.Errorf("%w: %q", ErrInvalidSessionID, params.SessionName)
	}
	stateDir, err := ResolveHerdrCoreStateDir(b.getenvFunc())
	if err != nil {
		return SessionSummary{}, fmt.Errorf("%w: %v", ErrInvalidTarget, err)
	}
	sockPath, err := SessionSocketPath(stateDir, params.SessionName)
	if err != nil {
		return SessionSummary{}, err
	}

	unlock := b.lockSession(params.SessionName)
	defer unlock()

	if probe := ProbeSessionSocket(ctx, sockPath); probe.Reachable {
		return SessionSummary{}, ErrSessionAlreadyRunning
	} else if !probe.DefinitelyStopped {
		return SessionSummary{}, ErrUnavailable
	}
	if pending := b.getPendingStopPID(params.SessionName); pending > 0 && pending != os.Getpid() {
		if kErr := syscall.Kill(pending, 0); kErr == nil || !errors.Is(kErr, syscall.ESRCH) {
			return SessionSummary{}, ErrUnavailable
		}
		b.clearPendingStopPID(params.SessionName)
	}
	if discovered, dErr := b.Client.DiscoverSessions(ctx); dErr == nil {
		for _, s := range discovered {
			if s.SessionName == params.SessionName && s.State == "running" {
				return SessionSummary{}, ErrSessionAlreadyRunning
			}
		}
	}

	sessionDir := filepath.Join(filepath.Clean(stateDir), params.SessionName)
	if _, err := verifySafeSessionDir(sessionDir); err != nil {
		return SessionSummary{}, err
	}

	lc, ok := b.Client.(SessionLifecycleClient)
	if !ok {
		return SessionSummary{}, ErrTargetIncompatible
	}
	if params.BeforeMutate != nil {
		if err := params.BeforeMutate(); err != nil {
			return SessionSummary{}, err
		}
	}
	if err := lc.StartSession(ctx, params.SessionName); err != nil {
		return SessionSummary{}, err
	}

	deadline := time.Now().Add(3 * time.Second)
	for {
		if probe := ProbeSessionSocket(ctx, sockPath); probe.Reachable {
			return SessionSummary{
				SessionID:   FormatSessionID(RuntimeCore, params.SessionName),
				SessionName: params.SessionName,
				Runtime:     RuntimeCore,
				State:       "running",
				IsDefault:   params.SessionName == "default",
				Deletable:   params.SessionName != "default",
				Version:     probe.Version,
				PID:         probe.PID,
				LivePanes:   probe.LivePanes,
				TotalPanes:  probe.TotalPanes,
				SocketPath:  sockPath,
			}, nil
		}
		if !time.Now().Before(deadline) {
			return SessionSummary{}, ErrUnavailable
		}
		select {
		case <-ctx.Done():
			return SessionSummary{}, ErrUnavailable
		case <-time.After(25 * time.Millisecond):
		}
	}
}

// DeleteSession unconditionally protects "default", checks live pane safety unless Force is true,
// consumes the caller's one-time nonce, stops running sessions, and removes the directory when Mode == "purge".
func (b *Bridge) DeleteSession(ctx context.Context, params DeleteSessionParams) (DeleteSessionResult, error) {
	if isDefaultSessionInput(params.SessionName) {
		return DeleteSessionResult{}, ErrDefaultSessionProtected
	}
	if !IsValidSessionName(params.SessionName) {
		return DeleteSessionResult{}, fmt.Errorf("%w: %q", ErrInvalidSessionID, params.SessionName)
	}
	if params.Mode != "park" && params.Mode != "purge" {
		return DeleteSessionResult{}, fmt.Errorf("%w: unsupported session.delete mode %q", ErrInvalidTarget, params.Mode)
	}

	stateDir, err := ResolveHerdrCoreStateDir(b.getenvFunc())
	if err != nil {
		return DeleteSessionResult{}, fmt.Errorf("%w: %v", ErrInvalidTarget, err)
	}
	sockPath, err := SessionSocketPath(stateDir, params.SessionName)
	if err != nil {
		return DeleteSessionResult{}, err
	}

	cleanStateDir := filepath.Clean(stateDir)
	sessionDir := filepath.Join(cleanStateDir, params.SessionName)

	unlock := b.lockSession(params.SessionName)
	defer unlock()

	dirExists, err := verifySafeSessionDir(sessionDir)
	if err != nil {
		return DeleteSessionResult{}, err
	}

	running := false
	livePanes := 0
	liveKnown := false
	daemonPID := 0
	foundInDiscovery := false
	probe := ProbeSessionSocket(ctx, sockPath)
	if probe.Reachable {
		running = true
		livePanes = probe.LivePanes
		liveKnown = probe.LivePanesKnown
		daemonPID = probe.PID
	}
	if discovered, dErr := b.Client.DiscoverSessions(ctx); dErr == nil {
		for _, s := range discovered {
			if s.SessionName == params.SessionName {
				foundInDiscovery = true
				if s.State == "running" {
					running = true
					if s.LivePanesKnown {
						if !probe.Reachable {
							liveKnown = true
						}
						if s.LivePanes > livePanes {
							livePanes = s.LivePanes
						}
					} else if !probe.Reachable {
						liveKnown = false
					}
					if daemonPID == 0 && s.PID > 0 {
						daemonPID = s.PID
					}
				}
				break
			}
		}
	}
	if daemonPID == 0 {
		daemonPID = b.getPendingStopPID(params.SessionName)
	}
	if !running && !probe.DefinitelyStopped {
		return DeleteSessionResult{}, ErrUnavailable
	}
	if !running && !dirExists && !foundInDiscovery && daemonPID == 0 {
		return DeleteSessionResult{}, ErrSessionNotFound
	}

	canonicalID := FormatSessionID(RuntimeCore, params.SessionName)
	if running && !params.Force {
		if !liveKnown {
			return DeleteSessionResult{}, ErrUnavailable
		}
		if livePanes > 0 {
			return DeleteSessionResult{}, &SessionNotEmptyError{
				SessionID: canonicalID,
				LivePanes: livePanes,
			}
		}
	}

	var lc SessionLifecycleClient
	if running {
		var ok bool
		lc, ok = b.Client.(SessionLifecycleClient)
		if !ok {
			return DeleteSessionResult{}, ErrTargetIncompatible
		}
	}

	if params.BeforeMutate != nil {
		if err := params.BeforeMutate(); err != nil {
			return DeleteSessionResult{}, err
		}
	}

	if running {
		if daemonPID > 0 {
			b.setPendingStopPID(params.SessionName, daemonPID)
		}
		if err := lc.StopSession(ctx, params.SessionName); err != nil {
			return DeleteSessionResult{}, err
		}
	}
	if running || daemonPID > 0 {
		deadline := time.Now().Add(3 * time.Second)
		for {
			stopProbe := ProbeSessionSocket(ctx, sockPath)
			pidExited := true
			if daemonPID > 0 && daemonPID != os.Getpid() {
				if kErr := syscall.Kill(daemonPID, 0); kErr == nil || !errors.Is(kErr, syscall.ESRCH) {
					pidExited = false
				}
			}
			if stopProbe.DefinitelyStopped && pidExited {
				b.clearPendingStopPID(params.SessionName)
				break
			}
			if !time.Now().Before(deadline) {
				return DeleteSessionResult{}, ErrUnavailable
			}
			select {
			case <-ctx.Done():
				return DeleteSessionResult{}, ErrUnavailable
			case <-time.After(25 * time.Millisecond):
			}
		}
	}

	if params.Mode == "purge" {
		target := filepath.Join(cleanStateDir, params.SessionName)
		if filepath.Dir(target) != cleanStateDir || filepath.Base(target) != params.SessionName || params.SessionName == "default" {
			return DeleteSessionResult{}, fmt.Errorf("%w: unsafe purge target %q", ErrInvalidTarget, target)
		}
		exists, vErr := verifySafeSessionDir(target)
		if vErr != nil {
			return DeleteSessionResult{}, vErr
		}
		if exists {
			if rmErr := os.RemoveAll(target); rmErr != nil {
				return DeleteSessionResult{}, fmt.Errorf("remove session directory %s: %w", target, rmErr)
			}
		}
	}

	return DeleteSessionResult{
		SessionID: canonicalID,
		Mode:      params.Mode,
		Forced:    params.Force,
		Deleted:   true,
	}, nil
}

func (b *Bridge) canonicalOrCleanPath(p string) string {
	if p == "" {
		return ""
	}
	if resolved, err := b.Realpath(p); err == nil && resolved != "" {
		return resolved
	}
	return filepath.Clean(p)
}

type coreWorkspaceProjection struct {
	summary WorkspaceSummary
}

func (b *Bridge) deriveCoreWorkspace(ctx context.Context, sessionName string, effCwd string) WorkspaceSummary {
	canonCwd := b.canonicalOrCleanPath(effCwd)
	gitInfo := resolveGitWorkspaceHelper(ctx, b.GitResolver, effCwd)

	groupPath := canonCwd
	repoRoot := gitInfo.RepoRoot
	isLinked := gitInfo.IsLinkedWorktree
	if gitInfo.TopLevel != "" {
		groupPath = gitInfo.TopLevel
		if repoRoot == "" {
			repoRoot = gitInfo.TopLevel
		}
	}

	localWSID := DeriveCoreWorkspaceLocalID(groupPath)
	sessionID := FormatSessionID(RuntimeCore, sessionName)
	wsID := FormatWorkspaceID(RuntimeCore, sessionName, localWSID)

	wsName := filepath.Base(groupPath)
	if wsName == "" || wsName == "." || wsName == "/" {
		wsName = "default"
	}

	refs := DeduplicateValidContextRefs(gitInfo.Refs)
	if refs == nil {
		refs = []string{}
	}

	return WorkspaceSummary{
		WorkspaceID:      wsID,
		LocalWorkspaceID: localWSID,
		SessionID:        sessionID,
		Runtime:          RuntimeCore,
		Name:             wsName,
		Cwd:              groupPath,
		RepoRoot:         repoRoot,
		IsLinkedWorktree: isLinked,
		Tabs:             []TabSummary{},
		ContextRefs:      refs,
	}
}

func (b *Bridge) validTerminals(terms []RawTerminal) []RawTerminal {
	out := make([]RawTerminal, 0, len(terms))
	for _, term := range terms {
		if ValidateLocalAddress(term.Address) == nil {
			out = append(out, term)
		}
	}
	return out
}

// ListSessions returns all discovered herdr-core sessions (running and stopped, with default always present).
// Running sessions are enriched with workspace and pane counts without failing the whole list on ErrUnavailable.
func (b *Bridge) ListSessions(ctx context.Context) ([]SessionSummary, error) {
	discovered, err := b.Client.DiscoverSessions(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]SessionSummary, 0, len(discovered))
	for _, s := range discovered {
		summary := SessionSummary{
			SessionID:   s.SessionID,
			SessionName: s.SessionName,
			Runtime:     RuntimeCore,
			State:       s.State,
			IsDefault:   s.IsDefault,
			Deletable:   s.Deletable,
			Version:     s.Version,
			PID:         s.PID,
			LivePanes:   s.LivePanes,
			TotalPanes:  s.TotalPanes,
			SocketPath:  s.SocketPath,
		}
		if s.State == "running" {
			if rawTerms, listErr := b.Client.ListTerminals(ctx, s.SessionName); listErr == nil {
				terms := b.validTerminals(rawTerms)
				wsSeen := make(map[string]struct{}, len(terms))
				for _, term := range terms {
					ws := b.deriveCoreWorkspace(ctx, s.SessionName, term.EffectiveCwd())
					wsSeen[ws.WorkspaceID] = struct{}{}
				}
				summary.WorkspaceCount = len(wsSeen)
				summary.PaneCount = len(terms)
			}
		}
		out = append(out, summary)
	}
	return out, nil
}

// ListWorkspaces projects running herdr-core session terminals into canonical core:<session>:ws_<12hex> groupings.
func (b *Bridge) ListWorkspaces(ctx context.Context, filterSessionID string) ([]WorkspaceSummary, error) {
	var targetSession string
	if filterSessionID != "" {
		name, _, err := NormalizeSessionID(filterSessionID)
		if err != nil {
			return nil, err
		}
		targetSession = name
	}

	discovered, err := b.Client.DiscoverSessions(ctx)
	if err != nil {
		return nil, err
	}

	order := make([]string, 0, 8)
	byID := make(map[string]*coreWorkspaceProjection, 8)
	for _, s := range discovered {
		if s.State != "running" {
			continue
		}
		if targetSession != "" && s.SessionName != targetSession {
			continue
		}
		rawTerms, listErr := b.Client.ListTerminals(ctx, s.SessionName)
		if listErr != nil {
			if errors.Is(listErr, ErrUnavailable) {
				continue
			}
			return nil, listErr
		}
		for _, term := range b.validTerminals(rawTerms) {
			ws := b.deriveCoreWorkspace(ctx, s.SessionName, term.EffectiveCwd())
			if existing, ok := byID[ws.WorkspaceID]; ok {
				existing.summary.PaneCount++
			} else {
				ws.PaneCount = 1
				cp := ws
				byID[ws.WorkspaceID] = &coreWorkspaceProjection{summary: cp}
				order = append(order, ws.WorkspaceID)
			}
		}
	}

	out := make([]WorkspaceSummary, 0, len(order))
	for _, id := range order {
		out = append(out, byID[id].summary)
	}
	return out, nil
}

// ListPanes returns herdr-core panes across running discovered sessions matching filter.
func (b *Bridge) ListPanes(ctx context.Context, filter PaneFilter, leaseLookup LeaseLookupFunc) ([]PaneSummary, error) {
	var targetSession string
	if filter.SessionID != "" {
		name, _, err := NormalizeSessionID(filter.SessionID)
		if err != nil {
			return nil, err
		}
		targetSession = name
	}
	if filter.WorkspaceID != "" {
		_, wsSession, _, err := ParseWorkspaceID(filter.WorkspaceID)
		if err != nil {
			return nil, err
		}
		if targetSession != "" && targetSession != wsSession {
			return []PaneSummary{}, nil
		}
		targetSession = wsSession
	}

	discovered, err := b.Client.DiscoverSessions(ctx)
	if err != nil {
		return nil, err
	}

	panes := make([]PaneSummary, 0, 8)
	activeKeys := make(map[paneStatusKey]struct{}, 8)
	for _, s := range discovered {
		if s.State != "running" {
			continue
		}
		if targetSession != "" && s.SessionName != targetSession {
			continue
		}
		rawTerms, listErr := b.Client.ListTerminals(ctx, s.SessionName)
		if listErr != nil {
			if errors.Is(listErr, ErrUnavailable) {
				continue
			}
			return nil, listErr
		}
		coreID := s.CoreID
		if coreID == "" {
			coreID = "core_" + s.SessionName
		}
		for _, term := range b.validTerminals(rawTerms) {
			summary := b.projectPane(ctx, coreID, s.SessionName, term, leaseLookup)
			activeKeys[paneStatusKey{paneID: summary.PaneID, generation: summary.PaneGeneration}] = struct{}{}

			if filter.WorkspaceID != "" && summary.WorkspaceID != filter.WorkspaceID {
				continue
			}
			if filter.State != "" && summary.OSC7501.State != filter.State {
				continue
			}
			if filter.ContextRef != "" && !slices.Contains(summary.ContextRefs, filter.ContextRef) {
				continue
			}
			panes = append(panes, summary)
		}
	}

	if targetSession == "" && filter.WorkspaceID == "" {
		b.pruneStaleOSCStates(activeKeys)
	}
	return panes, nil
}

func resolveTargetSessionAndAddr(parsed ParsedPaneID) (string, error) {
	if parsed.Runtime != RuntimeCore {
		return "", ErrPaneNotFound
	}
	sessName := parsed.SessionName
	if sessName == "" || parsed.LegacyBare {
		sessName = "default"
	}
	if !IsValidSessionName(sessName) {
		return "", ErrPaneNotFound
	}
	if err := ValidateLocalAddress(parsed.LocalPaneID); err != nil {
		return "", ErrPaneNotFound
	}
	return sessName, nil
}

// GetPane returns a single herdr-core pane summary using exactly 1 ServerStatus + 1 GetTerminal call.
func (b *Bridge) GetPane(ctx context.Context, parsed ParsedPaneID, leaseLookup LeaseLookupFunc) (PaneSummary, error) {
	sessName, err := resolveTargetSessionAndAddr(parsed)
	if err != nil {
		return PaneSummary{}, err
	}
	core, err := b.Client.ServerStatus(ctx, sessName)
	if err != nil {
		return PaneSummary{}, ErrUnavailable
	}
	term, err := b.Client.GetTerminal(ctx, sessName, parsed.LocalPaneID)
	if err != nil {
		if errors.Is(err, ErrUnavailable) {
			return PaneSummary{}, ErrUnavailable
		}
		return PaneSummary{}, ErrPaneNotFound
	}
	return b.projectPane(ctx, core.ID, sessName, term, leaseLookup), nil
}

// ReadPaneSnapshot returns the pane summary and bounded scrollback lines, updating OSC 7501 state if escape sequences appear in the stream.
func (b *Bridge) ReadPaneSnapshot(ctx context.Context, parsed ParsedPaneID, maxLines int, leaseLookup LeaseLookupFunc) (PaneSummary, []string, error) {
	sessName, err := resolveTargetSessionAndAddr(parsed)
	if err != nil {
		return PaneSummary{}, nil, err
	}
	summary, err := b.GetPane(ctx, parsed, leaseLookup)
	if err != nil {
		return PaneSummary{}, nil, err
	}
	lines, err := b.Client.ReadScrollback(ctx, sessName, parsed.LocalPaneID, maxLines)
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

// SendInput forwards takeover input bytes to the owning herdr-core session terminal.
func (b *Bridge) SendInput(ctx context.Context, parsed ParsedPaneID, data []byte) error {
	sessName, err := resolveTargetSessionAndAddr(parsed)
	if err != nil {
		return err
	}
	return b.Client.SendInput(ctx, sessName, parsed.LocalPaneID, data)
}

// ResizePane forwards resize requests to Client (returning ErrTargetIncompatible on hc 0.1.23+).
func (b *Bridge) ResizePane(ctx context.Context, parsed ParsedPaneID, cols, rows int) error {
	sessName, err := resolveTargetSessionAndAddr(parsed)
	if err != nil {
		return err
	}
	return b.Client.ResizeTerminal(ctx, sessName, parsed.LocalPaneID, cols, rows)
}

// CreatePane validates target anchors and working directory, then spawns a detached background terminal in herdr-core.
func (b *Bridge) CreatePane(ctx context.Context, params CreatePaneParams) (PaneSummary, error) {
	sessName, sessionID, normErr := NormalizeSessionID(params.SessionID)
	if normErr != nil {
		return PaneSummary{}, normErr
	}
	unlock := b.lockSession(sessName)
	defer unlock()
	discovered, discErr := b.Client.DiscoverSessions(ctx)
	if discErr != nil {
		return PaneSummary{}, discErr
	}
	foundSession := false
	for _, s := range discovered {
		if s.SessionName == sessName {
			foundSession = true
			if s.State == "stopped" {
				return PaneSummary{}, ErrSessionStopped
			}
			break
		}
	}
	if !foundSession {
		return PaneSummary{}, ErrSessionNotFound
	}
	core, err := b.Client.ServerStatus(ctx, sessName)
	if err != nil {
		return PaneSummary{}, ErrUnavailable
	}

	mode := params.Mode
	if mode == "" {
		mode = "background"
	}
	switch mode {
	case "background":
	case "split-right", "split-down", "new-tab", "new-workspace":
		return PaneSummary{}, ErrTargetIncompatible
	default:
		return PaneSummary{}, fmt.Errorf("%w: unsupported mode %q", ErrInvalidTarget, mode)
	}

	if params.Cwd == "" && params.WorkspaceID == "" && params.TargetPaneID == "" {
		return PaneSummary{}, fmt.Errorf("%w: cwd inheritance requires target_pane_id or workspace_id", ErrInvalidTarget)
	}

	var anchorCwd string
	if params.TargetPaneID != "" {
		parsedTarget, pErr := ParsePaneID(params.TargetPaneID)
		if pErr != nil || parsedTarget.Runtime != RuntimeCore || (!parsedTarget.LegacyBare && parsedTarget.SessionName != sessName) {
			return PaneSummary{}, ErrPaneNotFound
		}
		targetTerm, tErr := b.Client.GetTerminal(ctx, sessName, parsedTarget.LocalPaneID)
		if tErr != nil {
			if errors.Is(tErr, ErrUnavailable) {
				return PaneSummary{}, ErrUnavailable
			}
			return PaneSummary{}, ErrPaneNotFound
		}
		targetSummary := b.projectPane(ctx, core.ID, sessName, targetTerm, nil)
		if params.WorkspaceID != "" && targetSummary.WorkspaceID != params.WorkspaceID {
			return PaneSummary{}, fmt.Errorf("%w: target_pane_id does not belong to workspace_id", ErrInvalidTarget)
		}
		anchorCwd = targetSummary.Cwd
	} else if params.WorkspaceID != "" {
		wsList, wsErr := b.ListWorkspaces(ctx, sessionID)
		if wsErr != nil {
			return PaneSummary{}, wsErr
		}
		foundWS := false
		for _, ws := range wsList {
			if ws.WorkspaceID == params.WorkspaceID {
				anchorCwd = ws.Cwd
				foundWS = true
				break
			}
		}
		if !foundWS {
			return PaneSummary{}, ErrWorkspaceNotFound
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

	creator, ok := b.Client.(BackgroundTerminalCreator)
	if !ok {
		return PaneSummary{}, ErrTargetIncompatible
	}
	if params.BeforeSpawn != nil {
		if err := params.BeforeSpawn(); err != nil {
			return PaneSummary{}, err
		}
	}
	created, createErr := creator.CreateTerminal(ctx, sessName, resolvedCwd, params.Name, params.Command)
	if createErr != nil {
		return PaneSummary{}, createErr
	}
	return b.projectPane(ctx, core.ID, sessName, created, nil), nil
}

// ValidateExistingCanonicalDir verifies rawDir is absolute and resolves via realpath + os.Stat to an existing directory.
func ValidateExistingCanonicalDir(rawDir string, realpath RealpathFunc) (string, error) {
	if rawDir == "" || !filepath.IsAbs(rawDir) {
		return "", fmt.Errorf("%w: working directory %q must be an absolute path", ErrInvalidTarget, rawDir)
	}
	if realpath == nil {
		realpath = DefaultRealpath
	}
	resolved, err := realpath(rawDir)
	if err != nil || resolved == "" || !filepath.IsAbs(resolved) {
		return "", fmt.Errorf("%w: working directory %q does not exist", ErrInvalidTarget, rawDir)
	}
	st, statErr := os.Stat(resolved)
	if statErr != nil || !st.IsDir() {
		return "", fmt.Errorf("%w: working directory %q is not an existing directory", ErrInvalidTarget, rawDir)
	}
	return resolved, nil
}

func projectAgentMetadata(term RawTerminal) (displayName string, agentPane bool, herdrSpace, herdrTab string) {
	isNamedAgent := agentPaneNameRe.MatchString(term.Name)
	if isNamedAgent {
		displayName = "[C] " + strings.TrimPrefix(term.Name, "c-")
	} else {
		displayName = term.Name
	}
	agentPane = isNamedAgent || term.Labels["subagent_pane"] == "1" || term.Labels["owner"] == "tether"
	herdrSpace = term.Labels["herdr.space"]
	herdrTab = term.Labels["herdr.tab"]
	return displayName, agentPane, herdrSpace, herdrTab
}

func (b *Bridge) projectPane(ctx context.Context, coreID, sessionName string, term RawTerminal, leaseLookup LeaseLookupFunc) PaneSummary {
	canonicalPaneID := FormatPaneID(RuntimeCore, sessionName, term.Address)
	sessionID := FormatSessionID(RuntimeCore, sessionName)
	effCwd := term.EffectiveCwd()
	ws := b.deriveCoreWorkspace(ctx, sessionName, effCwd)

	gen := ComputeCorePaneGeneration(coreID, term.Address, term.CreatedMs, term.ProgramStartedMs)
	now := b.Now()
	key := paneStatusKey{paneID: canonicalPaneID, generation: gen}

	var osc OSC7501Status
	b.mu.Lock()
	prev, hadPrev := b.oscStates[key]
	if term.Status != nil {
		candidate := NormalizeRawOSC7501(term.Status, now)
		if hadPrev && prev.State == candidate.State && prev.Kind == candidate.Kind && prev.App == candidate.App && prev.ID == candidate.ID && prev.Msg == candidate.Msg {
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

	lifecycle := term.State
	if lifecycle != "live" && lifecycle != "finished" {
		lifecycle = "live"
	}

	var takeover TakeoverState
	if leaseLookup != nil {
		takeover = leaseLookup(canonicalPaneID, gen)
	}

	refs := ExtractPaneContextRefs(ctx, term, b.GitResolver)
	if refs == nil {
		refs = []string{}
	}

	displayName, agentPane, herdrSpace, herdrTab := projectAgentMetadata(term)

	return PaneSummary{
		PaneID:         canonicalPaneID,
		LocalPaneID:    term.Address,
		Runtime:        RuntimeCore,
		SessionID:      sessionID,
		WorkspaceID:    ws.WorkspaceID,
		TabID:          nil,
		PaneGeneration: gen,
		Name:           term.Name,
		DisplayName:    displayName,
		AgentPane:      agentPane,
		HerdrSpace:     herdrSpace,
		HerdrTab:       herdrTab,
		Cwd:            effCwd,
		Lifecycle:      lifecycle,
		OSC7501:        osc,
		ContextRefs:    refs,
		Takeover:       takeover,
	}
}

func (b *Bridge) pruneStaleOSCStates(active map[paneStatusKey]struct{}) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for k := range b.oscStates {
		if _, ok := active[k]; !ok {
			delete(b.oscStates, k)
		}
	}
}
