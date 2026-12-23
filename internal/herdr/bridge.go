package herdr

import (
	"context"
	"slices"
	"strings"
	"sync"
	"time"
)

// SessionSummary describes an active herdr-core multiplexer session for GET /api/v1/sessions.
type SessionSummary struct {
	SessionID string `json:"session_id"`
	Runtime   string `json:"runtime"`
	Version   string `json:"version"`
	PID       int    `json:"pid"`
	PaneCount int    `json:"pane_count"`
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
	SessionID      string        `json:"session_id"`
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

// Bridge projects non-invasive herdr-core sessions and scoped panes with OSC 7501 and I5 context_refs metadata.
type Bridge struct {
	Client      Client
	GitResolver GitRefResolver
	Realpath    RealpathFunc
	Now         func() time.Time

	mu        sync.Mutex
	oscStates map[paneStatusKey]OSC7501Status
}

// NewBridge constructs a herdr Bridge with sensible defaults.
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

// ListSessions returns active herdr-core session metadata with scoped pane counts.
func (b *Bridge) ListSessions(ctx context.Context, workspaceRoots []string) ([]SessionSummary, error) {
	core, err := b.Client.ServerStatus(ctx)
	if err != nil {
		return nil, ErrUnavailable
	}
	terms, err := b.Client.ListTerminals(ctx)
	if err != nil {
		return nil, ErrUnavailable
	}
	scopedCount := 0
	for _, term := range terms {
		if IsTerminalAllowed(term, workspaceRoots, b.Realpath) {
			scopedCount++
		}
	}
	return []SessionSummary{
		{
			SessionID: core.ID,
			Runtime:   "herdr-core",
			Version:   core.Version,
			PID:       core.PID,
			PaneCount: scopedCount,
		},
	}, nil
}

// ListPanes returns all allowlisted panes, optionally filtered by context_ref and/or osc7501.state.
func (b *Bridge) ListPanes(
	ctx context.Context,
	workspaceRoots []string,
	filterContextRef string,
	filterState string,
	leaseLookup LeaseLookupFunc,
) ([]PaneSummary, error) {
	core, err := b.Client.ServerStatus(ctx)
	if err != nil {
		return nil, ErrUnavailable
	}
	terms, err := b.Client.ListTerminals(ctx)
	if err != nil {
		return nil, ErrUnavailable
	}

	panes := make([]PaneSummary, 0, len(terms))
	activeKeys := make(map[paneStatusKey]struct{}, len(terms))
	for _, term := range terms {
		if !IsTerminalAllowed(term, workspaceRoots, b.Realpath) {
			continue
		}
		summary := b.projectPane(ctx, core.ID, term, leaseLookup)
		activeKeys[paneStatusKey{paneID: summary.PaneID, generation: summary.PaneGeneration}] = struct{}{}

		if filterState != "" && summary.OSC7501.State != filterState {
			continue
		}
		if filterContextRef != "" && !slices.Contains(summary.ContextRefs, filterContextRef) {
			continue
		}
		panes = append(panes, summary)
	}

	b.pruneStaleOSCStates(activeKeys)
	return panes, nil
}

// GetPane returns a single allowlisted pane summary or ErrPaneNotFound if absent or out of scope.
func (b *Bridge) GetPane(
	ctx context.Context,
	paneID string,
	workspaceRoots []string,
	leaseLookup LeaseLookupFunc,
) (PaneSummary, error) {
	if err := ValidatePaneID(paneID); err != nil {
		return PaneSummary{}, ErrPaneNotFound
	}
	core, err := b.Client.ServerStatus(ctx)
	if err != nil {
		return PaneSummary{}, ErrUnavailable
	}
	term, err := b.Client.GetTerminal(ctx, paneID)
	if err != nil {
		if err == ErrUnavailable {
			return PaneSummary{}, ErrUnavailable
		}
		return PaneSummary{}, ErrPaneNotFound
	}
	if !IsTerminalAllowed(term, workspaceRoots, b.Realpath) {
		return PaneSummary{}, ErrPaneNotFound
	}
	return b.projectPane(ctx, core.ID, term, leaseLookup), nil
}

// ReadPaneSnapshot returns the allowlisted pane summary and bounded scrollback lines, updating OSC 7501 state if escape sequences appear in the stream.
func (b *Bridge) ReadPaneSnapshot(
	ctx context.Context,
	paneID string,
	workspaceRoots []string,
	maxLines int,
	leaseLookup LeaseLookupFunc,
) (PaneSummary, []string, error) {
	summary, err := b.GetPane(ctx, paneID, workspaceRoots, leaseLookup)
	if err != nil {
		return PaneSummary{}, nil, err
	}
	lines, err := b.Client.ReadScrollback(ctx, paneID, maxLines)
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

func (b *Bridge) projectPane(ctx context.Context, sessionID string, term RawTerminal, leaseLookup LeaseLookupFunc) PaneSummary {
	gen := ComputePaneGeneration(sessionID, term.Address, term.CreatedMs, term.ProgramStartedMs)
	now := b.Now()
	key := paneStatusKey{paneID: term.Address, generation: gen}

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
		takeover = leaseLookup(term.Address, gen)
	}

	refs := ExtractPaneContextRefs(ctx, term, b.GitResolver)
	return PaneSummary{
		PaneID:         term.Address,
		SessionID:      sessionID,
		PaneGeneration: gen,
		Name:           term.Name,
		Cwd:            term.Cwd,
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
