package herdr

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// SessionSummary describes an active herdr-tui or herdr-core multiplexer session for GET /api/v1/sessions.
type SessionSummary struct {
	SessionID      string `json:"session_id"`
	SessionName    string `json:"session_name"`
	Runtime        string `json:"runtime"`
	Version        string `json:"version"`
	PID            int    `json:"pid"`
	WorkspaceCount int    `json:"workspace_count"`
	PaneCount      int    `json:"pane_count"`
}

// TabSummary describes a tab inside a herdr-tui workspace for GET /api/v1/workspaces.
type TabSummary struct {
	TabID      string `json:"tab_id"`
	LocalTabID string `json:"local_tab_id"`
	Name       string `json:"name"`
	Focused    bool   `json:"focused"`
	PaneCount  int    `json:"pane_count"`
}

// WorkspaceSummary describes a herdr-tui native workspace or a herdr-core directory/repo workspace grouping.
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

// Bridge implements RuntimeBackend for non-invasive herdr-core (hc 0.1.23+) sessions, workspaces, and panes.
type Bridge struct {
	Client      Client
	GitResolver GitRefResolver
	Realpath    RealpathFunc
	Now         func() time.Time

	mu        sync.Mutex
	oscStates map[paneStatusKey]OSC7501Status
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

func (b *Bridge) sessionName() string {
	if sp, ok := b.Client.(SessionNameProvider); ok {
		if name := sp.SessionName(); IsValidSimpleSegment(name) {
			return name
		}
	}
	return "default"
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

// ListSessions returns active herdr-core session metadata with workspace and pane counts.
func (b *Bridge) ListSessions(ctx context.Context) ([]SessionSummary, error) {
	core, err := b.Client.ServerStatus(ctx)
	if err != nil {
		return nil, ErrUnavailable
	}
	rawTerms, err := b.Client.ListTerminals(ctx)
	if err != nil {
		return nil, ErrUnavailable
	}
	terms := b.validTerminals(rawTerms)
	sessName := b.sessionName()
	wsSeen := make(map[string]struct{}, len(terms))
	for _, term := range terms {
		ws := b.deriveCoreWorkspace(ctx, sessName, term.EffectiveCwd())
		wsSeen[ws.WorkspaceID] = struct{}{}
	}
	return []SessionSummary{
		{
			SessionID:      FormatSessionID(RuntimeCore, sessName),
			SessionName:    sessName,
			Runtime:        RuntimeCore,
			Version:        core.Version,
			PID:            core.PID,
			WorkspaceCount: len(wsSeen),
			PaneCount:      len(terms),
		},
	}, nil
}

// ListWorkspaces projects herdr-core terminals into canonical core:<session>:ws_<12hex> workspace groupings.
func (b *Bridge) ListWorkspaces(ctx context.Context, filterSessionID string) ([]WorkspaceSummary, error) {
	if _, err := b.Client.ServerStatus(ctx); err != nil {
		return nil, ErrUnavailable
	}
	rawTerms, err := b.Client.ListTerminals(ctx)
	if err != nil {
		return nil, ErrUnavailable
	}
	sessName := b.sessionName()
	sessionID := FormatSessionID(RuntimeCore, sessName)
	if filterSessionID != "" && filterSessionID != sessionID {
		return []WorkspaceSummary{}, nil
	}

	terms := b.validTerminals(rawTerms)
	order := make([]string, 0, len(terms))
	byID := make(map[string]*coreWorkspaceProjection, len(terms))
	for _, term := range terms {
		ws := b.deriveCoreWorkspace(ctx, sessName, term.EffectiveCwd())
		if existing, ok := byID[ws.WorkspaceID]; ok {
			existing.summary.PaneCount++
		} else {
			ws.PaneCount = 1
			cp := ws
			byID[ws.WorkspaceID] = &coreWorkspaceProjection{summary: cp}
			order = append(order, ws.WorkspaceID)
		}
	}

	out := make([]WorkspaceSummary, 0, len(order))
	for _, id := range order {
		out = append(out, byID[id].summary)
	}
	return out, nil
}

// ListPanes returns all herdr-core panes matching filter.
func (b *Bridge) ListPanes(ctx context.Context, filter PaneFilter, leaseLookup LeaseLookupFunc) ([]PaneSummary, error) {
	if filter.Runtime != "" && filter.Runtime != RuntimeCore {
		return []PaneSummary{}, nil
	}
	core, err := b.Client.ServerStatus(ctx)
	if err != nil {
		return nil, ErrUnavailable
	}
	rawTerms, err := b.Client.ListTerminals(ctx)
	if err != nil {
		return nil, ErrUnavailable
	}

	sessName := b.sessionName()
	sessionID := FormatSessionID(RuntimeCore, sessName)
	if filter.SessionID != "" && filter.SessionID != sessionID {
		return []PaneSummary{}, nil
	}

	terms := b.validTerminals(rawTerms)
	panes := make([]PaneSummary, 0, len(terms))
	activeKeys := make(map[paneStatusKey]struct{}, len(terms))
	for _, term := range terms {
		summary := b.projectPane(ctx, core.ID, sessName, term, leaseLookup)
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

	b.pruneStaleOSCStates(activeKeys)
	return panes, nil
}

func (b *Bridge) checkParsedTarget(parsed ParsedPaneID) (string, error) {
	if parsed.Runtime != RuntimeCore {
		return "", ErrPaneNotFound
	}
	sessName := b.sessionName()
	if !parsed.LegacyBare && parsed.SessionName != sessName {
		return "", ErrPaneNotFound
	}
	if err := ValidateLocalAddress(parsed.LocalPaneID); err != nil {
		return "", ErrPaneNotFound
	}
	return sessName, nil
}

// GetPane returns a single herdr-core pane summary by canonical core:<session>:<addr> or unambiguous bare <addr>.
func (b *Bridge) GetPane(ctx context.Context, parsed ParsedPaneID, leaseLookup LeaseLookupFunc) (PaneSummary, error) {
	sessName, err := b.checkParsedTarget(parsed)
	if err != nil {
		core, stErr := b.Client.ServerStatus(ctx)
		_ = core
		if stErr != nil {
			return PaneSummary{}, ErrUnavailable
		}
		return PaneSummary{}, ErrPaneNotFound
	}
	core, err := b.Client.ServerStatus(ctx)
	if err != nil {
		return PaneSummary{}, ErrUnavailable
	}
	term, err := b.Client.GetTerminal(ctx, parsed.LocalPaneID)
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
	summary, err := b.GetPane(ctx, parsed, leaseLookup)
	if err != nil {
		return PaneSummary{}, nil, err
	}
	lines, err := b.Client.ReadScrollback(ctx, parsed.LocalPaneID, maxLines)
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

// SendInput forwards takeover input bytes to the herdr-core terminal.
func (b *Bridge) SendInput(ctx context.Context, parsed ParsedPaneID, data []byte) error {
	if _, err := b.checkParsedTarget(parsed); err != nil {
		return err
	}
	return b.Client.SendInput(ctx, parsed.LocalPaneID, data)
}

// ResizePane forwards resize requests to Client (returning ErrTargetIncompatible on hc 0.1.23+).
func (b *Bridge) ResizePane(ctx context.Context, parsed ParsedPaneID, cols, rows int) error {
	if _, err := b.checkParsedTarget(parsed); err != nil {
		return err
	}
	return b.Client.ResizeTerminal(ctx, parsed.LocalPaneID, cols, rows)
}

// CreatePane validates target anchors and working directory, then spawns a detached background terminal in herdr-core.
func (b *Bridge) CreatePane(ctx context.Context, params CreatePaneParams) (PaneSummary, error) {
	core, err := b.Client.ServerStatus(ctx)
	if err != nil {
		return PaneSummary{}, ErrUnavailable
	}
	sessName := b.sessionName()
	sessionID := FormatSessionID(RuntimeCore, sessName)
	if params.SessionID != sessionID {
		return PaneSummary{}, ErrSessionNotFound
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
		targetTerm, tErr := b.Client.GetTerminal(ctx, parsedTarget.LocalPaneID)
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
	created, createErr := creator.CreateTerminal(ctx, resolvedCwd, params.Name, params.Command)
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

	return PaneSummary{
		PaneID:         canonicalPaneID,
		LocalPaneID:    term.Address,
		Runtime:        RuntimeCore,
		SessionID:      sessionID,
		WorkspaceID:    ws.WorkspaceID,
		TabID:          nil,
		PaneGeneration: gen,
		Name:           term.Name,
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
