package herdr

import (
	"context"
	"errors"
)

// PaneFilter constrains panes.list queries across runtime, session, workspace, context_ref, and OSC 7501 state.
type PaneFilter struct {
	Runtime     string
	SessionID   string
	WorkspaceID string
	ContextRef  string
	State       string
}

// WorkspaceFilter constrains workspaces.list queries across runtime and session.
type WorkspaceFilter struct {
	Runtime   string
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

// RuntimeBackend abstracts one non-destructive herdr runtime adapter (herdr-tui or herdr-core).
type RuntimeBackend interface {
	RuntimeName() string
	ListSessions(ctx context.Context) ([]SessionSummary, error)
	ListWorkspaces(ctx context.Context, sessionID string) ([]WorkspaceSummary, error)
	ListPanes(ctx context.Context, filter PaneFilter, leaseLookup LeaseLookupFunc) ([]PaneSummary, error)
	GetPane(ctx context.Context, parsed ParsedPaneID, leaseLookup LeaseLookupFunc) (PaneSummary, error)
	ReadPaneSnapshot(ctx context.Context, parsed ParsedPaneID, maxLines int, leaseLookup LeaseLookupFunc) (PaneSummary, []string, error)
	SendInput(ctx context.Context, parsed ParsedPaneID, data []byte) error
	ResizePane(ctx context.Context, parsed ParsedPaneID, cols, rows int) error
	CreatePane(ctx context.Context, params CreatePaneParams) (PaneSummary, error)
}

// RuntimeRouter merges active herdr-tui and herdr-core runtime backends under canonical tui:/core: identifiers.
// Read queries return ErrUnavailable (503 HERDR_UNAVAILABLE) only when neither runtime is reachable.
type RuntimeRouter struct {
	TUI  RuntimeBackend
	Core RuntimeBackend
}

// NewRuntimeRouter constructs a dual-runtime router merging optional TUI and Core backends.
func NewRuntimeRouter(tuiBackend, coreBackend RuntimeBackend) *RuntimeRouter {
	return &RuntimeRouter{
		TUI:  tuiBackend,
		Core: coreBackend,
	}
}

func (r *RuntimeRouter) otherReachable(ctx context.Context, other RuntimeBackend) bool {
	if other == nil {
		return false
	}
	_, err := other.ListSessions(ctx)
	return err == nil
}

// ListSessions enumerates live sessions across active herdr-tui and herdr-core backends.
func (r *RuntimeRouter) ListSessions(ctx context.Context, runtimeFilter string) ([]SessionSummary, error) {
	out := make([]SessionSummary, 0, 4)
	anyReachable := false

	if runtimeFilter == "" || runtimeFilter == RuntimeTUI {
		if r.TUI != nil {
			sessions, err := r.TUI.ListSessions(ctx)
			if err == nil {
				anyReachable = true
				out = append(out, sessions...)
			} else if !errors.Is(err, ErrUnavailable) {
				return nil, err
			}
		}
	} else if r.otherReachable(ctx, r.TUI) {
		anyReachable = true
	}

	if runtimeFilter == "" || runtimeFilter == RuntimeCore {
		if r.Core != nil {
			sessions, err := r.Core.ListSessions(ctx)
			if err == nil {
				anyReachable = true
				out = append(out, sessions...)
			} else if !errors.Is(err, ErrUnavailable) {
				return nil, err
			}
		}
	} else if r.otherReachable(ctx, r.Core) {
		anyReachable = true
	}

	if !anyReachable {
		return nil, ErrUnavailable
	}
	return out, nil
}

// ListWorkspaces enumerates workspaces across active herdr-tui and herdr-core backends.
func (r *RuntimeRouter) ListWorkspaces(ctx context.Context, filter WorkspaceFilter) ([]WorkspaceSummary, error) {
	targetRuntime := filter.Runtime
	if filter.SessionID != "" {
		rt, _, err := ParseSessionID(filter.SessionID)
		if err != nil {
			return nil, err
		}
		if targetRuntime != "" && targetRuntime != rt {
			if r.otherReachable(ctx, r.TUI) || r.otherReachable(ctx, r.Core) {
				return []WorkspaceSummary{}, nil
			}
			return nil, ErrUnavailable
		}
		targetRuntime = rt
	}

	out := make([]WorkspaceSummary, 0, 4)
	anyReachable := false

	if targetRuntime == "" || targetRuntime == RuntimeTUI {
		if r.TUI != nil {
			ws, err := r.TUI.ListWorkspaces(ctx, filter.SessionID)
			if err == nil {
				anyReachable = true
				out = append(out, ws...)
			} else if !errors.Is(err, ErrUnavailable) {
				return nil, err
			}
		}
	} else if r.otherReachable(ctx, r.TUI) {
		anyReachable = true
	}

	if targetRuntime == "" || targetRuntime == RuntimeCore {
		if r.Core != nil {
			ws, err := r.Core.ListWorkspaces(ctx, filter.SessionID)
			if err == nil {
				anyReachable = true
				out = append(out, ws...)
			} else if !errors.Is(err, ErrUnavailable) {
				return nil, err
			}
		}
	} else if r.otherReachable(ctx, r.Core) {
		anyReachable = true
	}

	if !anyReachable {
		return nil, ErrUnavailable
	}
	return out, nil
}

// ListPanes enumerates panes across active herdr-tui and herdr-core backends matching filter.
func (r *RuntimeRouter) ListPanes(ctx context.Context, filter PaneFilter, leaseLookup LeaseLookupFunc) ([]PaneSummary, error) {
	targetRuntime := filter.Runtime
	if filter.SessionID != "" {
		rt, _, err := ParseSessionID(filter.SessionID)
		if err != nil {
			return nil, err
		}
		if targetRuntime != "" && targetRuntime != rt {
			if r.otherReachable(ctx, r.TUI) || r.otherReachable(ctx, r.Core) {
				return []PaneSummary{}, nil
			}
			return nil, ErrUnavailable
		}
		targetRuntime = rt
	}
	if filter.WorkspaceID != "" {
		rt, sessName, _, err := ParseWorkspaceID(filter.WorkspaceID)
		if err != nil {
			return nil, err
		}
		if targetRuntime != "" && targetRuntime != rt {
			if r.otherReachable(ctx, r.TUI) || r.otherReachable(ctx, r.Core) {
				return []PaneSummary{}, nil
			}
			return nil, ErrUnavailable
		}
		if filter.SessionID != "" && filter.SessionID != FormatSessionID(rt, sessName) {
			if r.otherReachable(ctx, r.TUI) || r.otherReachable(ctx, r.Core) {
				return []PaneSummary{}, nil
			}
			return nil, ErrUnavailable
		}
		targetRuntime = rt
	}

	out := make([]PaneSummary, 0, 8)
	anyReachable := false

	if targetRuntime == "" || targetRuntime == RuntimeTUI {
		if r.TUI != nil {
			panes, err := r.TUI.ListPanes(ctx, filter, leaseLookup)
			if err == nil {
				anyReachable = true
				out = append(out, panes...)
			} else if !errors.Is(err, ErrUnavailable) {
				return nil, err
			}
		}
	} else if r.otherReachable(ctx, r.TUI) {
		anyReachable = true
	}

	if targetRuntime == "" || targetRuntime == RuntimeCore {
		if r.Core != nil {
			panes, err := r.Core.ListPanes(ctx, filter, leaseLookup)
			if err == nil {
				anyReachable = true
				out = append(out, panes...)
			} else if !errors.Is(err, ErrUnavailable) {
				return nil, err
			}
		}
	} else if r.otherReachable(ctx, r.Core) {
		anyReachable = true
	}

	if !anyReachable {
		return nil, ErrUnavailable
	}
	return out, nil
}

func (r *RuntimeRouter) selectBackendForPane(paneID string) (RuntimeBackend, ParsedPaneID, error) {
	parsed, err := ParsePaneID(paneID)
	if err != nil {
		return nil, ParsedPaneID{}, ErrPaneNotFound
	}
	switch parsed.Runtime {
	case RuntimeTUI:
		if r.TUI == nil {
			if r.Core != nil {
				if _, cErr := r.Core.ListSessions(context.Background()); cErr == nil {
					return nil, ParsedPaneID{}, ErrPaneNotFound
				}
			}
			return nil, ParsedPaneID{}, ErrUnavailable
		}
		return r.TUI, parsed, nil
	case RuntimeCore:
		if r.Core == nil {
			if r.TUI != nil {
				if _, tErr := r.TUI.ListSessions(context.Background()); tErr == nil {
					return nil, ParsedPaneID{}, ErrPaneNotFound
				}
			}
			return nil, ParsedPaneID{}, ErrUnavailable
		}
		return r.Core, parsed, nil
	default:
		return nil, ParsedPaneID{}, ErrPaneNotFound
	}
}

// GetPane resolves canonical tui:*, canonical core:*, or unambiguous legacy bare <addr> pane summaries.
func (r *RuntimeRouter) GetPane(ctx context.Context, paneID string, leaseLookup LeaseLookupFunc) (PaneSummary, error) {
	backend, parsed, err := r.selectBackendForPane(paneID)
	if err != nil {
		return PaneSummary{}, err
	}
	pane, err := backend.GetPane(ctx, parsed, leaseLookup)
	if errors.Is(err, ErrUnavailable) {
		if parsed.Runtime == RuntimeTUI && r.otherReachable(ctx, r.Core) {
			return PaneSummary{}, ErrPaneNotFound
		}
		if parsed.Runtime == RuntimeCore && r.otherReachable(ctx, r.TUI) {
			return PaneSummary{}, ErrPaneNotFound
		}
	}
	return pane, err
}

// ReadPaneSnapshot fetches the pane summary and bounded scrollback lines from the owning runtime backend.
func (r *RuntimeRouter) ReadPaneSnapshot(ctx context.Context, paneID string, maxLines int, leaseLookup LeaseLookupFunc) (PaneSummary, []string, error) {
	backend, parsed, err := r.selectBackendForPane(paneID)
	if err != nil {
		return PaneSummary{}, nil, err
	}
	pane, lines, err := backend.ReadPaneSnapshot(ctx, parsed, maxLines, leaseLookup)
	if errors.Is(err, ErrUnavailable) {
		if parsed.Runtime == RuntimeTUI && r.otherReachable(ctx, r.Core) {
			return PaneSummary{}, nil, ErrPaneNotFound
		}
		if parsed.Runtime == RuntimeCore && r.otherReachable(ctx, r.TUI) {
			return PaneSummary{}, nil, ErrPaneNotFound
		}
	}
	return pane, lines, err
}

// SendInput relays takeover input bytes to the owning runtime backend.
func (r *RuntimeRouter) SendInput(ctx context.Context, paneID string, data []byte) error {
	backend, parsed, err := r.selectBackendForPane(paneID)
	if err != nil {
		return err
	}
	return backend.SendInput(ctx, parsed, data)
}

// ResizePane relays takeover resize dimensions to the owning runtime backend (or returns ErrTargetIncompatible).
func (r *RuntimeRouter) ResizePane(ctx context.Context, paneID string, cols, rows int) error {
	backend, parsed, err := r.selectBackendForPane(paneID)
	if err != nil {
		return err
	}
	return backend.ResizePane(ctx, parsed, cols, rows)
}

// CreatePane routes POST /api/v1/panes to the target session's runtime backend.
func (r *RuntimeRouter) CreatePane(ctx context.Context, params CreatePaneParams) (PaneSummary, error) {
	rt, _, err := ParseSessionID(params.SessionID)
	if err != nil {
		return PaneSummary{}, err
	}
	switch rt {
	case RuntimeTUI:
		if r.TUI == nil {
			if r.otherReachable(ctx, r.Core) {
				return PaneSummary{}, ErrSessionNotFound
			}
			return PaneSummary{}, ErrUnavailable
		}
		pane, createErr := r.TUI.CreatePane(ctx, params)
		if errors.Is(createErr, ErrUnavailable) && r.otherReachable(ctx, r.Core) {
			return PaneSummary{}, ErrSessionNotFound
		}
		return pane, createErr
	case RuntimeCore:
		if r.Core == nil {
			if r.otherReachable(ctx, r.TUI) {
				return PaneSummary{}, ErrSessionNotFound
			}
			return PaneSummary{}, ErrUnavailable
		}
		pane, createErr := r.Core.CreatePane(ctx, params)
		if errors.Is(createErr, ErrUnavailable) && r.otherReachable(ctx, r.TUI) {
			return PaneSummary{}, ErrSessionNotFound
		}
		return pane, createErr
	default:
		return PaneSummary{}, ErrInvalidSessionID
	}
}
