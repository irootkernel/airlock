package uds

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"airlock/internal/config"
	"airlock/internal/herdr"
	"airlock/internal/security"
	"airlock/internal/tide"
)

// TakeoverController abstracts step-up HMAC lease and user pane-creation verification.
type TakeoverController interface {
	LookupState(paneID string, paneGeneration uint64) herdr.TakeoverState
	HandleAcquire(ctx context.Context, pane herdr.PaneSummary, headers RequestHeaders, body []byte, remoteEnabled bool) (any, *APIError)
	HandleRelease(ctx context.Context, paneID string, headers RequestHeaders, body []byte) (any, *APIError)
	HandleInput(ctx context.Context, pane herdr.PaneSummary, headers RequestHeaders, body []byte, remoteEnabled bool, sendFn func([]byte) error) (any, *APIError)
	HandleResize(ctx context.Context, pane herdr.PaneSummary, headers RequestHeaders, body []byte, remoteEnabled bool, resizeFn func(cols, rows int) error) (any, *APIError)
	HandleCreate(ctx context.Context, headers RequestHeaders, body []byte, remoteEnabled bool, createFn func(herdr.CreatePaneParams) (herdr.PaneSummary, error)) (any, *APIError)
	HandleSessionCreate(ctx context.Context, headers RequestHeaders, body []byte, remoteEnabled bool, createFn func(herdr.CreateSessionParams) (herdr.SessionSummary, error)) (any, *APIError)
	HandleSessionDelete(ctx context.Context, rawSessionID string, headers RequestHeaders, body []byte, remoteEnabled bool, deleteFn func(herdr.DeleteSessionParams) (herdr.DeleteSessionResult, error)) (any, *APIError)
	FlushIncompatible(ctx context.Context, cfg config.Config, isPaneAllowed func(paneID string) bool)
	Close() error
}

// ServerOptions configures an Airlock Gul I1/I2/I3 HTTP/1.1 + NDJSON server.
type ServerOptions struct {
	ToolVersion       string
	InstanceID        string
	Paths             config.Paths
	InitialConfig     config.Config
	Router            *herdr.RuntimeRouter
	Bridge            *herdr.Bridge
	Takeover          TakeoverController
	WatchHub          *WatchHub
	Now               func() time.Time
	KeepaliveInterval time.Duration
	PollInterval      time.Duration
}

// Server serves Gul Rev 1.7.0 I1/I2/I3 endpoints over Airlock's 0600 local UDS.
type Server struct {
	toolVersion       string
	instanceID        string
	paths             config.Paths
	router            *herdr.RuntimeRouter
	takeover          TakeoverController
	watchHub          *WatchHub
	now               func() time.Time
	keepaliveInterval time.Duration
	pollInterval      time.Duration
	apiDigest         string

	mu       sync.RWMutex
	cfg      config.Config
	stopCh   chan struct{}
	stopOnce sync.Once
}

// NewServer constructs a Gul I1/I2/I3 server instance and wires coalesced per-pane polling on WatchHub.
func NewServer(opts ServerOptions) *Server {
	toolVer := strings.TrimPrefix(opts.ToolVersion, "v")
	if toolVer == "" {
		toolVer = "0.1.0"
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	hub := opts.WatchHub
	if hub == nil {
		hub = NewWatchHub()
	}
	router := opts.Router
	if router == nil {
		if opts.Bridge != nil {
			router = herdr.NewRuntimeRouter(opts.Bridge)
		} else {
			router = herdr.NewDefaultRuntimeRouter(nil, nil, nowFn)
		}
	}
	keepalive := opts.KeepaliveInterval
	if keepalive <= 0 {
		keepalive = 15 * time.Second
	}
	poll := opts.PollInterval
	if poll <= 0 {
		poll = 250 * time.Millisecond
	}

	s := &Server{
		toolVersion:       toolVer,
		instanceID:        opts.InstanceID,
		paths:             opts.Paths,
		router:            router,
		takeover:          opts.Takeover,
		watchHub:          hub,
		now:               nowFn,
		keepaliveInterval: keepalive,
		pollInterval:      poll,
		apiDigest:         AirlockAPIDigest(),
		cfg:               opts.InitialConfig,
		stopCh:            make(chan struct{}),
	}

	hub.ConfigurePoller(poll, func(ctx context.Context, paneID string) (herdr.PaneSummary, []string, error) {
		curCfg := s.currentConfig()
		maxLines := curCfg.ScrollbackLines
		if maxLines <= 0 {
			maxLines = config.DefaultScrollbackLines
		}
		return s.router.ReadPaneSnapshot(ctx, paneID, maxLines, s.leaseLookup)
	})
	return s
}

// WatchHub returns the server's NDJSON event hub so takeover transitions notify active watchers immediately.
func (s *Server) WatchHub() *WatchHub {
	return s.watchHub
}

// Close shuts down active pane.watch loops, coalesced pollers, and takeover timers cleanly without touching herdr/hc sessions.
func (s *Server) Close() error {
	s.stopOnce.Do(func() {
		close(s.stopCh)
	})
	s.watchHub.Close()
	if s.takeover != nil {
		return s.takeover.Close()
	}
	return nil
}

func (s *Server) currentConfig() config.Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg
}

func (s *Server) leaseLookup(paneID string, gen uint64) herdr.TakeoverState {
	if s.takeover == nil {
		return herdr.TakeoverState{Locked: false}
	}
	return s.takeover.LookupState(paneID, gen)
}

// ServeHTTP routes Gul I1/I3 discovery and /api/v1/* endpoints, accepting Host: localhost over UDS.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path

	switch {
	case path == "/aquarium/v1/describe":
		s.handleDescribe(w, r)
		return
	case path == "/aquarium/v1/operations":
		s.handleOperations(w, r)
		return
	case path == "/api/v1/sessions":
		if r.Method == http.MethodPost {
			s.handleSessionCreate(w, r)
			return
		}
		s.handleSessionsList(w, r)
		return
	case strings.HasPrefix(path, "/api/v1/sessions/"):
		s.handleSessionSubroute(w, r, strings.TrimPrefix(path, "/api/v1/sessions/"))
		return
	case path == "/api/v1/workspaces":
		s.handleWorkspacesList(w, r)
		return
	case path == "/api/v1/panes":
		if r.Method == http.MethodPost {
			s.handlePaneCreate(w, r)
			return
		}
		s.handlePanesList(w, r)
		return
	case path == "/api/v1/service/reload":
		s.handleServiceReload(w, r)
		return
	case strings.HasPrefix(path, "/api/v1/panes/"):
		s.handlePaneSubroute(w, r, strings.TrimPrefix(path, "/api/v1/panes/"))
		return
	default:
		cfg := s.currentConfig()
		hdr, apiErr := ParseAquariumHeaders(r, cfg.RemoteTerminalEnabled, true)
		if apiErr != nil {
			writeEnvelopeAPIError(w, apiErr, hdr.RequestID)
			return
		}
		writeEnvelopeAPIError(w, &APIError{
			HTTPStatus: http.StatusNotFound,
			Code:       "PANE_NOT_FOUND",
			Message:    fmt.Sprintf("unknown endpoint %q", path),
			Retryable:  false,
		}, hdr.RequestID)
	}
}

func (s *Server) handleSessionsList(w http.ResponseWriter, r *http.Request) {
	cfg := s.currentConfig()
	hdr, apiErr := ParseAquariumHeaders(r, cfg.RemoteTerminalEnabled, true)
	if apiErr != nil {
		writeEnvelopeAPIError(w, apiErr, hdr.RequestID)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeEnvelopeAPIError(w, invalidReq("sessions.list requires GET"), hdr.RequestID)
		return
	}

	sessions, err := s.router.ListSessions(r.Context())
	if err != nil {
		writeHerdrError(w, err, hdr.RequestID)
		return
	}
	writeEnvelopeData(w, r.Method, map[string]any{"sessions": sessions}, hdr.RequestID)
}

func (s *Server) handleSessionCreate(w http.ResponseWriter, r *http.Request) {
	cfg := s.currentConfig()
	hdr, apiErr := ParseAquariumHeaders(r, cfg.RemoteTerminalEnabled, true)
	if apiErr != nil {
		writeEnvelopeAPIError(w, apiErr, hdr.RequestID)
		return
	}
	if s.takeover == nil {
		writeEnvelopeAPIError(w, &APIError{
			HTTPStatus: http.StatusForbidden,
			Code:       "STEPUP_REQUIRED",
			Message:    "step-up verifier is not configured",
			Retryable:  false,
		}, hdr.RequestID)
		return
	}

	body, readErr := readBoundedJSONBody(r.Body, 16*1024)
	if readErr != nil {
		writeEnvelopeAPIError(w, invalidReq(readErr.Error()), hdr.RequestID)
		return
	}

	data, createAPIErr := s.takeover.HandleSessionCreate(r.Context(), hdr, body, cfg.RemoteTerminalEnabled, func(params herdr.CreateSessionParams) (herdr.SessionSummary, error) {
		return s.router.CreateSession(r.Context(), params)
	})
	if createAPIErr != nil {
		writeEnvelopeAPIError(w, createAPIErr, hdr.RequestID)
		return
	}
	writeEnvelopeData(w, r.Method, data, hdr.RequestID)
}

func (s *Server) handleSessionSubroute(w http.ResponseWriter, r *http.Request, tail string) {
	rawID, uErr := url.PathUnescape(tail)
	// Unconditional first-line default session protection BEFORE header policy checks, body read, token check, socket probe, or filesystem access.
	if r.Method == http.MethodDelete && uErr == nil && security.IsDefaultSessionIdentifier(rawID) {
		reqID := tide.NewRequestID()
		if supplied := r.Header.Get("Aquarium-Request-Id"); supplied != "" && len(supplied) >= 16 && len(supplied) <= 64 {
			reqID = supplied
		}
		writeEnvelopeAPIError(w, mapSecurityError(security.ErrDefaultSessionProtected), reqID)
		return
	}

	cfg := s.currentConfig()
	hdr, apiErr := ParseAquariumHeaders(r, cfg.RemoteTerminalEnabled, true)
	if apiErr != nil {
		writeEnvelopeAPIError(w, apiErr, hdr.RequestID)
		return
	}

	if uErr != nil || rawID == "" || strings.ContainsRune(rawID, '/') {
		writeEnvelopeAPIError(w, invalidReq("invalid session_id"), hdr.RequestID)
		return
	}
	if r.Method != http.MethodDelete {
		writeEnvelopeAPIError(w, invalidReq("session.delete requires DELETE"), hdr.RequestID)
		return
	}
	if s.takeover == nil {
		writeEnvelopeAPIError(w, &APIError{
			HTTPStatus: http.StatusForbidden,
			Code:       "STEPUP_REQUIRED",
			Message:    "step-up verifier is not configured",
			Retryable:  false,
		}, hdr.RequestID)
		return
	}

	body, readErr := readBoundedJSONBody(r.Body, 16*1024)
	if readErr != nil {
		writeEnvelopeAPIError(w, invalidReq(readErr.Error()), hdr.RequestID)
		return
	}

	data, delAPIErr := s.takeover.HandleSessionDelete(r.Context(), rawID, hdr, body, cfg.RemoteTerminalEnabled, func(params herdr.DeleteSessionParams) (herdr.DeleteSessionResult, error) {
		return s.router.DeleteSession(r.Context(), params)
	})
	if delAPIErr != nil {
		writeEnvelopeAPIError(w, delAPIErr, hdr.RequestID)
		return
	}
	writeEnvelopeData(w, r.Method, data, hdr.RequestID)
}

func (s *Server) handleWorkspacesList(w http.ResponseWriter, r *http.Request) {
	cfg := s.currentConfig()
	hdr, apiErr := ParseAquariumHeaders(r, cfg.RemoteTerminalEnabled, true)
	if apiErr != nil {
		writeEnvelopeAPIError(w, apiErr, hdr.RequestID)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeEnvelopeAPIError(w, invalidReq("workspaces.list requires GET"), hdr.RequestID)
		return
	}

	filterSession := r.URL.Query().Get("session_id")
	if filterSession != "" {
		_, canonID, err := herdr.NormalizeSessionID(filterSession)
		if err != nil {
			writeEnvelopeAPIError(w, invalidReq("invalid session_id query parameter"), hdr.RequestID)
			return
		}
		filterSession = canonID
	}

	workspaces, err := s.router.ListWorkspaces(r.Context(), herdr.WorkspaceFilter{
		SessionID: filterSession,
	})
	if err != nil {
		writeHerdrError(w, err, hdr.RequestID)
		return
	}
	writeEnvelopeData(w, r.Method, map[string]any{"workspaces": workspaces}, hdr.RequestID)
}

func (s *Server) handlePanesList(w http.ResponseWriter, r *http.Request) {
	cfg := s.currentConfig()
	hdr, apiErr := ParseAquariumHeaders(r, cfg.RemoteTerminalEnabled, true)
	if apiErr != nil {
		writeEnvelopeAPIError(w, apiErr, hdr.RequestID)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeEnvelopeAPIError(w, invalidReq("panes.list requires GET"), hdr.RequestID)
		return
	}

	q := r.URL.Query()
	filterSession := q.Get("session_id")
	if filterSession != "" {
		_, canonID, err := herdr.NormalizeSessionID(filterSession)
		if err != nil {
			writeEnvelopeAPIError(w, invalidReq("invalid session_id query parameter"), hdr.RequestID)
			return
		}
		filterSession = canonID
	}
	filterWorkspace := q.Get("workspace_id")
	if filterWorkspace != "" {
		if _, _, _, err := herdr.ParseWorkspaceID(filterWorkspace); err != nil {
			writeEnvelopeAPIError(w, invalidReq("invalid workspace_id query parameter"), hdr.RequestID)
			return
		}
	}
	filterRef := q.Get("context_ref")
	if filterRef != "" && !herdr.IsValidContextRef(filterRef) {
		writeEnvelopeAPIError(w, invalidReq("invalid context_ref query parameter"), hdr.RequestID)
		return
	}
	filterState := q.Get("state")
	if filterState != "" && !herdr.IsValidOSC7501FilterState(filterState) {
		writeEnvelopeAPIError(w, invalidReq("invalid state query parameter"), hdr.RequestID)
		return
	}

	panes, err := s.router.ListPanes(r.Context(), herdr.PaneFilter{
		SessionID:   filterSession,
		WorkspaceID: filterWorkspace,
		ContextRef:  filterRef,
		State:       filterState,
	}, s.leaseLookup)
	if err != nil {
		writeHerdrError(w, err, hdr.RequestID)
		return
	}
	writeEnvelopeData(w, r.Method, map[string]any{"panes": panes}, hdr.RequestID)
}

func (s *Server) handlePaneCreate(w http.ResponseWriter, r *http.Request) {
	cfg := s.currentConfig()
	hdr, apiErr := ParseAquariumHeaders(r, cfg.RemoteTerminalEnabled, true)
	if apiErr != nil {
		writeEnvelopeAPIError(w, apiErr, hdr.RequestID)
		return
	}
	if s.takeover == nil {
		writeEnvelopeAPIError(w, &APIError{
			HTTPStatus: http.StatusForbidden,
			Code:       "STEPUP_REQUIRED",
			Message:    "step-up verifier is not configured",
			Retryable:  false,
		}, hdr.RequestID)
		return
	}

	body, readErr := readBoundedJSONBody(r.Body, 32*1024)
	if readErr != nil {
		writeEnvelopeAPIError(w, invalidReq(readErr.Error()), hdr.RequestID)
		return
	}

	data, createAPIErr := s.takeover.HandleCreate(r.Context(), hdr, body, cfg.RemoteTerminalEnabled, func(params herdr.CreatePaneParams) (herdr.PaneSummary, error) {
		return s.router.CreatePane(r.Context(), params)
	})
	if createAPIErr != nil {
		writeEnvelopeAPIError(w, createAPIErr, hdr.RequestID)
		return
	}
	writeEnvelopeData(w, r.Method, data, hdr.RequestID)
}

func (s *Server) handlePaneSubroute(w http.ResponseWriter, r *http.Request, tail string) {
	cfg := s.currentConfig()
	hdr, apiErr := ParseAquariumHeaders(r, cfg.RemoteTerminalEnabled, true)
	if apiErr != nil {
		writeEnvelopeAPIError(w, apiErr, hdr.RequestID)
		return
	}

	parts := strings.Split(tail, "/")
	if len(parts) == 0 || parts[0] == "" {
		writeEnvelopeAPIError(w, invalidReq("missing pane_id"), hdr.RequestID)
		return
	}
	paneID := parts[0]
	if err := herdr.ValidatePaneID(paneID); err != nil {
		writeEnvelopeAPIError(w, &APIError{
			HTTPStatus: http.StatusNotFound,
			Code:       "PANE_NOT_FOUND",
			Message:    "pane not found",
			Retryable:  false,
		}, hdr.RequestID)
		return
	}

	if len(parts) == 1 {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeEnvelopeAPIError(w, invalidReq("pane.status requires GET"), hdr.RequestID)
			return
		}
		pane, err := s.router.GetPane(r.Context(), paneID, s.leaseLookup)
		if err != nil {
			writeHerdrError(w, err, hdr.RequestID)
			return
		}
		writeEnvelopeData(w, r.Method, map[string]any{"pane": pane}, hdr.RequestID)
		return
	}

	if len(parts) != 2 {
		writeEnvelopeAPIError(w, &APIError{
			HTTPStatus: http.StatusNotFound,
			Code:       "PANE_NOT_FOUND",
			Message:    "unknown pane sub-resource",
			Retryable:  false,
		}, hdr.RequestID)
		return
	}

	switch parts[1] {
	case "watch":
		s.handlePaneWatch(w, r, paneID, cfg, hdr)
	case "takeover":
		s.handlePaneTakeover(w, r, paneID, cfg, hdr)
	case "input":
		s.handlePaneInput(w, r, paneID, cfg, hdr)
	case "resize":
		s.handlePaneResize(w, r, paneID, cfg, hdr)
	default:
		writeEnvelopeAPIError(w, &APIError{
			HTTPStatus: http.StatusNotFound,
			Code:       "PANE_NOT_FOUND",
			Message:    "unknown pane operation",
			Retryable:  false,
		}, hdr.RequestID)
	}
}

func (s *Server) handlePaneTakeover(w http.ResponseWriter, r *http.Request, paneID string, cfg config.Config, hdr RequestHeaders) {
	if s.takeover == nil {
		writeEnvelopeAPIError(w, &APIError{
			HTTPStatus: http.StatusForbidden,
			Code:       "STEPUP_REQUIRED",
			Message:    "step-up takeover verifier is not configured",
			Retryable:  false,
		}, hdr.RequestID)
		return
	}

	body, readErr := readBoundedJSONBody(r.Body, 16*1024)
	if readErr != nil {
		writeEnvelopeAPIError(w, invalidReq(readErr.Error()), hdr.RequestID)
		return
	}

	switch r.Method {
	case http.MethodPost:
		unlockSession := s.router.LockPaneSession(paneID)
		defer unlockSession()
		pane, err := s.router.GetPane(r.Context(), paneID, s.leaseLookup)
		if err != nil {
			writeHerdrError(w, err, hdr.RequestID)
			return
		}
		data, apiErr := s.takeover.HandleAcquire(r.Context(), pane, hdr, body, cfg.RemoteTerminalEnabled)
		if apiErr != nil {
			writeEnvelopeAPIError(w, apiErr, hdr.RequestID)
			return
		}
		writeEnvelopeData(w, r.Method, data, hdr.RequestID)

	case http.MethodDelete:
		targetID := paneID
		if pane, err := s.router.GetPane(r.Context(), paneID, nil); err == nil && pane.PaneID != "" {
			targetID = pane.PaneID
		}
		data, apiErr := s.takeover.HandleRelease(r.Context(), targetID, hdr, body)
		if apiErr != nil {
			writeEnvelopeAPIError(w, apiErr, hdr.RequestID)
			return
		}
		writeEnvelopeData(w, r.Method, data, hdr.RequestID)

	default:
		writeEnvelopeAPIError(w, invalidReq("takeover endpoint accepts POST or DELETE"), hdr.RequestID)
	}
}

func (s *Server) handlePaneInput(w http.ResponseWriter, r *http.Request, paneID string, cfg config.Config, hdr RequestHeaders) {
	if r.Method != http.MethodPost {
		writeEnvelopeAPIError(w, invalidReq("pane.input requires POST"), hdr.RequestID)
		return
	}
	if s.takeover == nil {
		writeEnvelopeAPIError(w, &APIError{
			HTTPStatus: http.StatusForbidden,
			Code:       "STEPUP_REQUIRED",
			Message:    "step-up takeover verifier is not configured",
			Retryable:  false,
		}, hdr.RequestID)
		return
	}

	body, readErr := readBoundedJSONBody(r.Body, 32*1024)
	if readErr != nil {
		writeEnvelopeAPIError(w, invalidReq(readErr.Error()), hdr.RequestID)
		return
	}

	unlockSession := s.router.LockPaneSession(paneID)
	defer unlockSession()

	pane, err := s.router.GetPane(r.Context(), paneID, s.leaseLookup)
	if err != nil {
		writeHerdrError(w, err, hdr.RequestID)
		return
	}

	data, apiErr := s.takeover.HandleInput(r.Context(), pane, hdr, body, cfg.RemoteTerminalEnabled, func(raw []byte) error {
		return s.router.SendInput(r.Context(), pane.PaneID, raw)
	})
	if apiErr != nil {
		writeEnvelopeAPIError(w, apiErr, hdr.RequestID)
		return
	}
	writeEnvelopeData(w, r.Method, data, hdr.RequestID)
}

func (s *Server) handlePaneResize(w http.ResponseWriter, r *http.Request, paneID string, cfg config.Config, hdr RequestHeaders) {
	if r.Method != http.MethodPost {
		writeEnvelopeAPIError(w, invalidReq("pane.resize requires POST"), hdr.RequestID)
		return
	}
	if s.takeover == nil {
		writeEnvelopeAPIError(w, &APIError{
			HTTPStatus: http.StatusForbidden,
			Code:       "STEPUP_REQUIRED",
			Message:    "step-up takeover verifier is not configured",
			Retryable:  false,
		}, hdr.RequestID)
		return
	}

	body, readErr := readBoundedJSONBody(r.Body, 16*1024)
	if readErr != nil {
		writeEnvelopeAPIError(w, invalidReq(readErr.Error()), hdr.RequestID)
		return
	}

	unlockSession := s.router.LockPaneSession(paneID)
	defer unlockSession()

	pane, err := s.router.GetPane(r.Context(), paneID, s.leaseLookup)
	if err != nil {
		writeHerdrError(w, err, hdr.RequestID)
		return
	}

	data, apiErr := s.takeover.HandleResize(r.Context(), pane, hdr, body, cfg.RemoteTerminalEnabled, func(cols, rows int) error {
		return s.router.ResizePane(r.Context(), pane.PaneID, cols, rows)
	})
	if apiErr != nil {
		writeEnvelopeAPIError(w, apiErr, hdr.RequestID)
		return
	}
	writeEnvelopeData(w, r.Method, data, hdr.RequestID)
}

func (s *Server) handleServiceReload(w http.ResponseWriter, r *http.Request) {
	curCfg := s.currentConfig()
	hdr, apiErr := ParseAquariumHeaders(r, curCfg.RemoteTerminalEnabled, false)
	if apiErr != nil {
		writeEnvelopeAPIError(w, apiErr, hdr.RequestID)
		return
	}
	if r.Method != http.MethodPost {
		writeEnvelopeAPIError(w, invalidReq("service.reload requires POST"), hdr.RequestID)
		return
	}

	var nextCfg config.Config
	if s.paths.Home != "" {
		loaded, _, err := config.LoadEffective(s.paths)
		if err != nil {
			writeEnvelopeAPIError(w, invalidReq(fmt.Sprintf("reload config.yaml failed: %v", err)), hdr.RequestID)
			return
		}
		nextCfg = loaded
	} else {
		nextCfg = curCfg
	}

	s.mu.Lock()
	s.cfg = nextCfg
	s.mu.Unlock()

	if s.takeover != nil {
		s.takeover.FlushIncompatible(r.Context(), nextCfg, nil)
	}

	writeEnvelopeData(w, r.Method, map[string]any{
		"reloaded": true,
		"config":   nextCfg,
	}, hdr.RequestID)
}

func readBoundedJSONBody(body io.ReadCloser, maxBytes int64) ([]byte, error) {
	if body == nil {
		return nil, nil
	}
	defer func() { _ = body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(body, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read request body: %w", err)
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("request body exceeds %d bytes", maxBytes)
	}
	return raw, nil
}

func mapHerdrError(err error) *APIError {
	var notEmpty *herdr.SessionNotEmptyError
	switch {
	case errors.Is(err, security.ErrStepupRequired),
		errors.Is(err, security.ErrStepupExpired),
		errors.Is(err, security.ErrRemoteTerminalDisabled),
		errors.Is(err, security.ErrDefaultSessionProtected):
		return mapSecurityError(err)
	case errors.Is(err, herdr.ErrDefaultSessionProtected):
		return &APIError{
			HTTPStatus: http.StatusForbidden,
			Code:       "DEFAULT_SESSION_PROTECTED",
			Message:    "default herdr-core session cannot be deleted",
			Retryable:  false,
		}
	case errors.Is(err, herdr.ErrSessionAlreadyRunning):
		return &APIError{
			HTTPStatus: http.StatusConflict,
			Code:       "SESSION_ALREADY_RUNNING",
			Message:    "herdr-core session is already running",
			Retryable:  false,
		}
	case errors.As(err, &notEmpty):
		return &APIError{
			HTTPStatus: http.StatusConflict,
			Code:       "SESSION_NOT_EMPTY",
			Message:    notEmpty.Error(),
			Retryable:  false,
		}
	case errors.Is(err, herdr.ErrSessionNotEmpty):
		return &APIError{
			HTTPStatus: http.StatusConflict,
			Code:       "SESSION_NOT_EMPTY",
			Message:    err.Error(),
			Retryable:  false,
		}
	case errors.Is(err, herdr.ErrSessionStopped):
		return &APIError{
			HTTPStatus: http.StatusConflict,
			Code:       "SESSION_STOPPED",
			Message:    "herdr-core session is stopped",
			Retryable:  false,
		}
	case errors.Is(err, herdr.ErrUnavailable):
		return &APIError{
			HTTPStatus: http.StatusServiceUnavailable,
			Code:       "HERDR_UNAVAILABLE",
			Message:    "herdr runtime is unavailable",
			Retryable:  false,
		}
	case errors.Is(err, herdr.ErrSessionNotFound):
		return &APIError{
			HTTPStatus: http.StatusNotFound,
			Code:       "SESSION_NOT_FOUND",
			Message:    "session not found",
			Retryable:  false,
		}
	case errors.Is(err, herdr.ErrWorkspaceNotFound):
		return &APIError{
			HTTPStatus: http.StatusNotFound,
			Code:       "WORKSPACE_NOT_FOUND",
			Message:    "workspace not found",
			Retryable:  false,
		}
	case errors.Is(err, herdr.ErrTargetIncompatible):
		return &APIError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "TARGET_INCOMPATIBLE",
			Message:    "operation is incompatible with target runtime or pane",
			Retryable:  false,
		}
	case errors.Is(err, herdr.ErrInvalidTarget),
		errors.Is(err, herdr.ErrInvalidSessionID),
		errors.Is(err, herdr.ErrInvalidWorkspaceID),
		errors.Is(err, config.ErrSocketPathTooLong):
		return &APIError{
			HTTPStatus: http.StatusBadRequest,
			Code:       "INVALID_REQUEST",
			Message:    err.Error(),
			Retryable:  false,
		}
	default:
		return &APIError{
			HTTPStatus: http.StatusNotFound,
			Code:       "PANE_NOT_FOUND",
			Message:    "pane not found",
			Retryable:  false,
		}
	}
}

func writeHerdrError(w http.ResponseWriter, err error, requestID string) {
	writeEnvelopeAPIError(w, mapHerdrError(err), requestID)
}

func writeEnvelopeData(w http.ResponseWriter, method string, data any, requestID string) {
	out, err := tide.FormatEnvelopeSuccess(data, requestID)
	if err != nil {
		writeEnvelopeAPIError(w, &APIError{
			HTTPStatus: http.StatusInternalServerError,
			Code:       "INVALID_REQUEST",
			Message:    err.Error(),
			Retryable:  false,
		}, requestID)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if method != http.MethodHead {
		_, _ = io.WriteString(w, out)
	}
}

func writeEnvelopeAPIError(w http.ResponseWriter, apiErr *APIError, requestID string) {
	out := tide.FormatEnvelopeError(apiErr.Code, apiErr.Message, apiErr.Retryable, requestID)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(apiErr.HTTPStatus)
	_, _ = io.WriteString(w, out)
}
