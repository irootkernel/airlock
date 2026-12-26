package herdr

import (
	"context"
	"time"
)

// PaneFilter constrains panes.list queries across session, workspace, context_ref, and OSC 7501 state.
type PaneFilter struct {
	SessionID   string
	WorkspaceID string
	ContextRef  string
	State       string
}

// WorkspaceFilter constrains workspaces.list queries by session.
type WorkspaceFilter struct {
	SessionID string
}

// CreatePaneParams specifies target and process options for user-authorized POST /api/v1/panes (pane.create).
type CreatePaneParams struct {
	SessionID    string
	WorkspaceID  string
	TargetPaneID string
	Mode         string
	Cwd          string
	Name         string
	Command      []string
	BeforeSpawn  func() error
}

// CreateSessionParams specifies options for user-authorized POST /api/v1/sessions (session.create).
type CreateSessionParams struct {
	SessionName  string
	BeforeMutate func() error
}

// DeleteSessionParams specifies options for user-authorized DELETE /api/v1/sessions/{session_id} (session.delete).
type DeleteSessionParams struct {
	SessionName  string
	Mode         string
	Force        bool
	BeforeMutate func() error
}

// DeleteSessionResult summarizes the outcome of a session.delete operation.
type DeleteSessionResult struct {
	SessionID string `json:"session_id"`
	Mode      string `json:"mode"`
	Forced    bool   `json:"forced"`
	Deleted   bool   `json:"deleted"`
}

// RuntimeBackend abstracts the non-destructive herdr-core runtime adapter.
type RuntimeBackend interface {
	RuntimeName() string
	ListSessions(ctx context.Context) ([]SessionSummary, error)
	CreateSession(ctx context.Context, params CreateSessionParams) (SessionSummary, error)
	DeleteSession(ctx context.Context, params DeleteSessionParams) (DeleteSessionResult, error)
	ListWorkspaces(ctx context.Context, sessionID string) ([]WorkspaceSummary, error)
	ListPanes(ctx context.Context, filter PaneFilter, leaseLookup LeaseLookupFunc) ([]PaneSummary, error)
	GetPane(ctx context.Context, parsed ParsedPaneID, leaseLookup LeaseLookupFunc) (PaneSummary, error)
	ReadPaneSnapshot(ctx context.Context, parsed ParsedPaneID, maxLines int, leaseLookup LeaseLookupFunc) (PaneSummary, []string, error)
	SendInput(ctx context.Context, parsed ParsedPaneID, data []byte) error
	ResizePane(ctx context.Context, parsed ParsedPaneID, cols, rows int) error
	CreatePane(ctx context.Context, params CreatePaneParams) (PaneSummary, error)
}

// SessionLocker is optionally implemented by RuntimeBackend to serialize session mutations.
type SessionLocker interface {
	LockSession(sessionName string) func()
}

// RuntimeRouter wraps the single herdr-core RuntimeBackend and validates canonical identifiers.
type RuntimeRouter struct {
	Core RuntimeBackend
}

// NewRuntimeRouter constructs a single-runtime router backed by Core.
func NewRuntimeRouter(coreBackend RuntimeBackend) *RuntimeRouter {
	return &RuntimeRouter{Core: coreBackend}
}

// NewDefaultRuntimeRouter constructs a default multi-session herdr-core RuntimeRouter.
func NewDefaultRuntimeRouter(getenv func(string) string, environ func() []string, now func() time.Time) *RuntimeRouter {
	return NewRuntimeRouter(NewBridge(NewExecClient(getenv, environ), nil, nil, now))
}

// ListSessions enumerates discovered herdr-core sessions.
func (r *RuntimeRouter) ListSessions(ctx context.Context) ([]SessionSummary, error) {
	if r == nil || r.Core == nil {
		return nil, ErrUnavailable
	}
	return r.Core.ListSessions(ctx)
}

// CreateSession routes POST /api/v1/sessions to the herdr-core backend.
func (r *RuntimeRouter) CreateSession(ctx context.Context, params CreateSessionParams) (SessionSummary, error) {
	if r == nil || r.Core == nil {
		return SessionSummary{}, ErrUnavailable
	}
	if !IsValidSessionName(params.SessionName) {
		return SessionSummary{}, ErrInvalidSessionID
	}
	return r.Core.CreateSession(ctx, params)
}

// DeleteSession routes DELETE /api/v1/sessions/{session_id} to the herdr-core backend.
func (r *RuntimeRouter) DeleteSession(ctx context.Context, params DeleteSessionParams) (DeleteSessionResult, error) {
	if isDefaultSessionInput(params.SessionName) {
		return DeleteSessionResult{}, ErrDefaultSessionProtected
	}
	if r == nil || r.Core == nil {
		return DeleteSessionResult{}, ErrUnavailable
	}
	if !IsValidSessionName(params.SessionName) {
		return DeleteSessionResult{}, ErrInvalidSessionID
	}
	return r.Core.DeleteSession(ctx, params)
}

// ListWorkspaces enumerates workspaces across running herdr-core sessions matching filter.
func (r *RuntimeRouter) ListWorkspaces(ctx context.Context, filter WorkspaceFilter) ([]WorkspaceSummary, error) {
	if r == nil || r.Core == nil {
		return nil, ErrUnavailable
	}
	if filter.SessionID != "" {
		if _, _, err := NormalizeSessionID(filter.SessionID); err != nil {
			return nil, err
		}
	}
	return r.Core.ListWorkspaces(ctx, filter.SessionID)
}

// ListPanes enumerates panes across running herdr-core sessions matching filter.
func (r *RuntimeRouter) ListPanes(ctx context.Context, filter PaneFilter, leaseLookup LeaseLookupFunc) ([]PaneSummary, error) {
	if r == nil || r.Core == nil {
		return nil, ErrUnavailable
	}
	if filter.SessionID != "" {
		if _, _, err := NormalizeSessionID(filter.SessionID); err != nil {
			return nil, err
		}
	}
	if filter.WorkspaceID != "" {
		_, wsSession, _, err := ParseWorkspaceID(filter.WorkspaceID)
		if err != nil {
			return nil, err
		}
		if filter.SessionID != "" {
			sessName, _, _ := NormalizeSessionID(filter.SessionID)
			if sessName != wsSession {
				return []PaneSummary{}, nil
			}
		}
	}
	return r.Core.ListPanes(ctx, filter, leaseLookup)
}

func (r *RuntimeRouter) parsePaneTarget(paneID string) (RuntimeBackend, ParsedPaneID, error) {
	if r == nil || r.Core == nil {
		return nil, ParsedPaneID{}, ErrUnavailable
	}
	parsed, err := ParsePaneID(paneID)
	if err != nil {
		return nil, ParsedPaneID{}, ErrPaneNotFound
	}
	return r.Core, parsed, nil
}

// LockPaneSession serializes pane mutations against session lifecycle operations when supported by the backend.
func (r *RuntimeRouter) LockPaneSession(paneID string) func() {
	if r == nil || r.Core == nil {
		return func() {}
	}
	parsed, err := ParsePaneID(paneID)
	if err != nil {
		return func() {}
	}
	sessName, err := resolveTargetSessionAndAddr(parsed)
	if err != nil {
		return func() {}
	}
	locker, ok := r.Core.(SessionLocker)
	if !ok {
		return func() {}
	}
	return locker.LockSession(sessName)
}

// GetPane resolves canonical core:<session>:<addr> or legacy bare <addr> pane summaries.
func (r *RuntimeRouter) GetPane(ctx context.Context, paneID string, leaseLookup LeaseLookupFunc) (PaneSummary, error) {
	backend, parsed, err := r.parsePaneTarget(paneID)
	if err != nil {
		return PaneSummary{}, err
	}
	return backend.GetPane(ctx, parsed, leaseLookup)
}

// ReadPaneSnapshot fetches the pane summary and bounded scrollback lines from herdr-core.
func (r *RuntimeRouter) ReadPaneSnapshot(ctx context.Context, paneID string, maxLines int, leaseLookup LeaseLookupFunc) (PaneSummary, []string, error) {
	backend, parsed, err := r.parsePaneTarget(paneID)
	if err != nil {
		return PaneSummary{}, nil, err
	}
	return backend.ReadPaneSnapshot(ctx, parsed, maxLines, leaseLookup)
}

// SendInput relays takeover input bytes to the owning herdr-core session terminal.
func (r *RuntimeRouter) SendInput(ctx context.Context, paneID string, data []byte) error {
	backend, parsed, err := r.parsePaneTarget(paneID)
	if err != nil {
		return err
	}
	return backend.SendInput(ctx, parsed, data)
}

// ResizePane relays takeover resize dimensions to herdr-core (returning ErrTargetIncompatible on hc 0.1.23+).
func (r *RuntimeRouter) ResizePane(ctx context.Context, paneID string, cols, rows int) error {
	backend, parsed, err := r.parsePaneTarget(paneID)
	if err != nil {
		return err
	}
	return backend.ResizePane(ctx, parsed, cols, rows)
}

// CreatePane routes POST /api/v1/panes to the target herdr-core session.
func (r *RuntimeRouter) CreatePane(ctx context.Context, params CreatePaneParams) (PaneSummary, error) {
	if r == nil || r.Core == nil {
		return PaneSummary{}, ErrUnavailable
	}
	if _, _, err := NormalizeSessionID(params.SessionID); err != nil {
		return PaneSummary{}, err
	}
	return r.Core.CreatePane(ctx, params)
}
