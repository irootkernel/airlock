package uds

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"airlock/internal/config"
	"airlock/internal/herdr"
	"airlock/internal/tide"
)

// TakeoverController abstracts step-up HMAC lease management wired in TASK-008.
type TakeoverController interface {
	LookupState(paneID string, paneGeneration uint64) herdr.TakeoverState
	HandleAcquire(ctx context.Context, pane herdr.PaneSummary, headers RequestHeaders, body []byte, remoteEnabled bool) (any, *APIError)
	HandleRelease(ctx context.Context, paneID string, headers RequestHeaders, body []byte) (any, *APIError)
	HandleInput(ctx context.Context, pane herdr.PaneSummary, headers RequestHeaders, body []byte, remoteEnabled bool, sendFn func([]byte) error) (any, *APIError)
	HandleResize(ctx context.Context, pane herdr.PaneSummary, headers RequestHeaders, body []byte, remoteEnabled bool, resizeFn func(cols, rows int) error) (any, *APIError)
	FlushIncompatible(ctx context.Context, cfg config.Config, isPaneAllowed func(paneID string) bool)
	Close() error
}

// ServerOptions configures an Airlock Gul I1/I2/I3 HTTP/1.1 + NDJSON server.
type ServerOptions struct {
	ToolVersion       string
	InstanceID        string
	Paths             config.Paths
	InitialConfig     config.Config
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
	bridge            *herdr.Bridge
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

// NewServer constructs a Gul I1/I2/I3 server instance.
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
	bridge := opts.Bridge
	if bridge == nil {
		bridge = herdr.NewBridge(nil, nil, nil, nowFn)
	}
	keepalive := opts.KeepaliveInterval
	if keepalive <= 0 {
		keepalive = 15 * time.Second
	}
	poll := opts.PollInterval
	if poll <= 0 {
		poll = 250 * time.Millisecond
	}
	return &Server{
		toolVersion:       toolVer,
		instanceID:        opts.InstanceID,
		paths:             opts.Paths,
		bridge:            bridge,
		takeover:          opts.Takeover,
		watchHub:          hub,
		now:               nowFn,
		keepaliveInterval: keepalive,
		pollInterval:      poll,
		apiDigest:         AirlockAPIDigest(),
		cfg:               opts.InitialConfig,
		stopCh:            make(chan struct{}),
	}
}

// WatchHub returns the server's NDJSON event hub so takeover transitions can notify active watchers immediately.
func (s *Server) WatchHub() *WatchHub {
	return s.watchHub
}

// Close shuts down active pane.watch loops and takeover timers cleanly without touching herdr/hc sessions.
func (s *Server) Close() error {
	s.stopOnce.Do(func() {
		close(s.stopCh)
	})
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
		s.handleSessionsList(w, r)
		return
	case path == "/api/v1/panes":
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

func (s *Server) handleDescribe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	cfg := s.currentConfig()
	if hdr, apiErr := ParseAquariumHeaders(r, cfg.RemoteTerminalEnabled, true); apiErr != nil {
		writeEnvelopeAPIError(w, apiErr, hdr.RequestID)
		return
	}

	payload := map[string]any{
		"schema":       "aquarium.describe/v1",
		"tool":         "airlock",
		"tool_version": "v" + s.toolVersion,
		"instance_id":  s.instanceID,
		"peer_check":   "uid",
		"api": []map[string]any{
			{
				"base":     "/api/v1",
				"contract": "json-schema-2020-12",
				"digest":   s.apiDigest,
				"envelope": "airlock.envelope/v1",
			},
		},
		"manifest": "/aquarium/v1/operations",
		"events": []map[string]any{
			{
				"mode":      "ndjson",
				"scope":     "resource",
				"operation": "pane.watch",
			},
		},
		"required_headers": []string{},
		"capabilities": []string{
			"terminal-bridge",
			"osc-7501",
			"context-refs",
		},
		"content_origins": []string{},
	}
	raw, _ := tide.MarshalCompactJSON(payload)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(append(raw, '\n'))
	}
}

func (s *Server) handleOperations(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	cfg := s.currentConfig()
	if hdr, apiErr := ParseAquariumHeaders(r, cfg.RemoteTerminalEnabled, true); apiErr != nil {
		writeEnvelopeAPIError(w, apiErr, hdr.RequestID)
		return
	}

	remote := cfg.RemoteTerminalEnabled
	manifest := map[string]any{
		"schema": "aquarium.operation-manifest/v1",
		"tool":   "airlock",
		"api":    "/api/v1",
		"operations": []map[string]any{
			{
				"id":     "sessions.list",
				"method": "GET",
				"path":   "/sessions",
				"class":  "read",
				"remote": remote,
				"actor":  "user",
			},
			{
				"id":     "panes.list",
				"method": "GET",
				"path":   "/panes",
				"class":  "read",
				"remote": remote,
				"actor":  "user",
			},
			{
				"id":     "pane.status",
				"method": "GET",
				"path":   "/panes/{pane_id}",
				"class":  "read",
				"remote": remote,
				"actor":  "user",
			},
			{
				"id":       "pane.watch",
				"method":   "GET",
				"path":     "/panes/{pane_id}/watch",
				"class":    "read",
				"blocking": true,
				"response": "stream",
				"remote":   remote,
				"actor":    "user",
			},
			{
				"id":          "pane.takeover.acquire",
				"method":      "POST",
				"path":        "/panes/{pane_id}/takeover",
				"class":       "action",
				"remote":      remote,
				"actor":       "user",
				"idempotency": "key-optional",
				"preconditions": []map[string]string{
					{"in": "body", "name": "pane_generation"},
					{"in": "body", "name": "stepup_token"},
				},
			},
			{
				"id":          "pane.takeover.release",
				"method":      "DELETE",
				"path":        "/panes/{pane_id}/takeover",
				"class":       "action",
				"remote":      remote,
				"actor":       "user",
				"idempotency": "natural",
			},
			{
				"id":          "pane.input",
				"method":      "POST",
				"path":        "/panes/{pane_id}/input",
				"class":       "action",
				"remote":      remote,
				"actor":       "user",
				"idempotency": "none",
				"preconditions": []map[string]string{
					{"in": "body", "name": "lease_id"},
					{"in": "body", "name": "stepup_token"},
				},
			},
			{
				"id":          "pane.resize",
				"method":      "POST",
				"path":        "/panes/{pane_id}/resize",
				"class":       "action",
				"remote":      remote,
				"actor":       "user",
				"idempotency": "natural",
				"preconditions": []map[string]string{
					{"in": "body", "name": "lease_id"},
					{"in": "body", "name": "stepup_token"},
				},
			},
			{
				"id":          "service.reload",
				"method":      "POST",
				"path":        "/service/reload",
				"class":       "admin_config",
				"remote":      false,
				"actor":       "user",
				"idempotency": "natural",
			},
		},
		"errors": []map[string]any{
			{"code": "HERDR_UNAVAILABLE", "http_status": 503, "action_class": "unavailable", "retryable": false},
			{"code": "PANE_NOT_FOUND", "http_status": 404, "action_class": "target_missing", "retryable": false},
			{"code": "PANE_GENERATION_MISMATCH", "http_status": 409, "action_class": "refresh", "retryable": false},
			{"code": "TAKEOVER_LOCKED", "http_status": 409, "action_class": "denied", "retryable": false},
			{"code": "STEPUP_REQUIRED", "http_status": 403, "action_class": "denied", "retryable": false},
			{"code": "STEPUP_EXPIRED", "http_status": 403, "action_class": "refresh", "retryable": false},
			{"code": "REMOTE_TERMINAL_DISABLED", "http_status": 403, "action_class": "denied", "retryable": false},
			{"code": "INVALID_REQUEST", "http_status": 400, "action_class": "fix_request", "retryable": false},
		},
	}

	raw, _ := tide.MarshalCompactJSON(manifest)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(append(raw, '\n'))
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

	sessions, err := s.bridge.ListSessions(r.Context(), cfg.WorkspaceRoots)
	if err != nil {
		writeHerdrError(w, err, hdr.RequestID)
		return
	}
	writeEnvelopeData(w, r.Method, map[string]any{"sessions": sessions}, hdr.RequestID)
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

	panes, err := s.bridge.ListPanes(r.Context(), cfg.WorkspaceRoots, filterRef, filterState, s.leaseLookup)
	if err != nil {
		writeHerdrError(w, err, hdr.RequestID)
		return
	}
	writeEnvelopeData(w, r.Method, map[string]any{"panes": panes}, hdr.RequestID)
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
		pane, err := s.bridge.GetPane(r.Context(), paneID, cfg.WorkspaceRoots, s.leaseLookup)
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

func (s *Server) handlePaneWatch(w http.ResponseWriter, r *http.Request, paneID string, cfg config.Config, hdr RequestHeaders) {
	if r.Method != http.MethodGet {
		writeEnvelopeAPIError(w, invalidReq("pane.watch requires GET"), hdr.RequestID)
		return
	}
	// Read-only invariant: discard/ignore any accidental GET body without reading input commands.
	if r.Body != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1024))
	}

	maxLines := cfg.ScrollbackLines
	if maxLines <= 0 {
		maxLines = config.DefaultScrollbackLines
	}
	tailLines := min(200, maxLines)
	if rawTail := r.URL.Query().Get("tail_lines"); rawTail != "" {
		n, err := strconv.Atoi(rawTail)
		if err != nil || n <= 0 {
			writeEnvelopeAPIError(w, invalidReq("tail_lines must be a positive integer"), hdr.RequestID)
			return
		}
		if n > maxLines {
			n = maxLines
		}
		tailLines = n
	}

	pane, initialLines, err := s.bridge.ReadPaneSnapshot(r.Context(), paneID, cfg.WorkspaceRoots, tailLines, s.leaseLookup)
	if err != nil {
		writeHerdrError(w, err, hdr.RequestID)
		return
	}

	flusher, canFlush := w.(http.Flusher)
	eventsCh, unsub := s.watchHub.Subscribe(paneID)
	defer unsub()

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)

	seq := uint64(1)
	if err := writeNDJSONFrame(w, flusher, canFlush, map[string]any{
		"type":            "snapshot",
		"seq":             seq,
		"pane_id":         pane.PaneID,
		"pane_generation": pane.PaneGeneration,
		"lines":           initialLines,
		"osc7501":         pane.OSC7501,
		"ts":              s.now().UTC().Format(time.RFC3339),
	}); err != nil {
		return
	}

	lastLines := initialLines
	lastOSC := pane.OSC7501
	lastTakeover := pane.Takeover
	lastGen := pane.PaneGeneration

	keepaliveTicker := time.NewTicker(s.keepaliveInterval)
	defer keepaliveTicker.Stop()
	pollTicker := time.NewTicker(s.pollInterval)
	defer pollTicker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.stopCh:
			return

		case ev := <-eventsCh:
			if ev.PaneGeneration != 0 && ev.PaneGeneration != lastGen {
				lastGen = ev.PaneGeneration
			}
			switch ev.Type {
			case "output":
				seq++
				if err := writeNDJSONFrame(w, flusher, canFlush, map[string]any{
					"type":            "output",
					"seq":             seq,
					"pane_id":         paneID,
					"pane_generation": lastGen,
					"chunk":           ev.Chunk,
					"ts":              s.now().UTC().Format(time.RFC3339),
				}); err != nil {
					return
				}
			case "status":
				osc := lastOSC
				if ev.OSC7501 != nil {
					osc = *ev.OSC7501
					lastOSC = osc
				}
				tk := lastTakeover
				if ev.Takeover != nil {
					tk = *ev.Takeover
					lastTakeover = tk
				}
				seq++
				if err := writeNDJSONFrame(w, flusher, canFlush, map[string]any{
					"type":            "status",
					"seq":             seq,
					"pane_id":         paneID,
					"pane_generation": lastGen,
					"osc7501":         osc,
					"takeover":        tk,
					"ts":              s.now().UTC().Format(time.RFC3339),
				}); err != nil {
					return
				}
			}

		case <-pollTicker.C:
			curCfg := s.currentConfig()
			curPane, curLines, pollErr := s.bridge.ReadPaneSnapshot(r.Context(), paneID, curCfg.WorkspaceRoots, tailLines, s.leaseLookup)
			if pollErr != nil {
				return
			}
			if curPane.PaneGeneration != lastGen {
				lastGen = curPane.PaneGeneration
				lastLines = curLines
				lastOSC = curPane.OSC7501
				lastTakeover = curPane.Takeover
				seq++
				if err := writeNDJSONFrame(w, flusher, canFlush, map[string]any{
					"type":            "snapshot",
					"seq":             seq,
					"pane_id":         curPane.PaneID,
					"pane_generation": curPane.PaneGeneration,
					"lines":           curLines,
					"osc7501":         curPane.OSC7501,
					"ts":              s.now().UTC().Format(time.RFC3339),
				}); err != nil {
					return
				}
				continue
			}

			if delta, changed := computeLineDelta(lastLines, curLines); changed && delta != "" {
				lastLines = curLines
				seq++
				if err := writeNDJSONFrame(w, flusher, canFlush, map[string]any{
					"type":            "output",
					"seq":             seq,
					"pane_id":         curPane.PaneID,
					"pane_generation": curPane.PaneGeneration,
					"chunk":           delta,
					"ts":              s.now().UTC().Format(time.RFC3339),
				}); err != nil {
					return
				}
			}

			if !equalOSC(lastOSC, curPane.OSC7501) || !equalTakeover(lastTakeover, curPane.Takeover) {
				lastOSC = curPane.OSC7501
				lastTakeover = curPane.Takeover
				seq++
				if err := writeNDJSONFrame(w, flusher, canFlush, map[string]any{
					"type":            "status",
					"seq":             seq,
					"pane_id":         curPane.PaneID,
					"pane_generation": curPane.PaneGeneration,
					"osc7501":         curPane.OSC7501,
					"takeover":        curPane.Takeover,
					"ts":              s.now().UTC().Format(time.RFC3339),
				}); err != nil {
					return
				}
			}

		case <-keepaliveTicker.C:
			seq++
			if err := writeNDJSONFrame(w, flusher, canFlush, map[string]any{
				"type": "keepalive",
				"seq":  seq,
				"ts":   s.now().UTC().Format(time.RFC3339),
			}); err != nil {
				return
			}
		}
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
		pane, err := s.bridge.GetPane(r.Context(), paneID, cfg.WorkspaceRoots, s.leaseLookup)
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
		data, apiErr := s.takeover.HandleRelease(r.Context(), paneID, hdr, body)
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

	pane, err := s.bridge.GetPane(r.Context(), paneID, cfg.WorkspaceRoots, s.leaseLookup)
	if err != nil {
		writeHerdrError(w, err, hdr.RequestID)
		return
	}

	data, apiErr := s.takeover.HandleInput(r.Context(), pane, hdr, body, cfg.RemoteTerminalEnabled, func(raw []byte) error {
		return s.bridge.Client.SendInput(r.Context(), paneID, raw)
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

	pane, err := s.bridge.GetPane(r.Context(), paneID, cfg.WorkspaceRoots, s.leaseLookup)
	if err != nil {
		writeHerdrError(w, err, hdr.RequestID)
		return
	}

	data, apiErr := s.takeover.HandleResize(r.Context(), pane, hdr, body, cfg.RemoteTerminalEnabled, func(cols, rows int) error {
		return s.bridge.Client.ResizeTerminal(r.Context(), paneID, cols, rows)
	})
	if apiErr != nil {
		writeEnvelopeAPIError(w, apiErr, hdr.RequestID)
		return
	}
	writeEnvelopeData(w, r.Method, data, hdr.RequestID)
}

func (s *Server) handleServiceReload(w http.ResponseWriter, r *http.Request) {
	// service.reload is unconditionally local-only (remote: false even if remote_terminal_enabled is true).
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
		s.takeover.FlushIncompatible(r.Context(), nextCfg, func(paneID string) bool {
			_, err := s.bridge.GetPane(r.Context(), paneID, nextCfg.WorkspaceRoots, nil)
			return err == nil
		})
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

func writeHerdrError(w http.ResponseWriter, err error, requestID string) {
	if errors.Is(err, herdr.ErrUnavailable) {
		writeEnvelopeAPIError(w, &APIError{
			HTTPStatus: http.StatusServiceUnavailable,
			Code:       "HERDR_UNAVAILABLE",
			Message:    "herdr-core runtime is unavailable",
			Retryable:  false,
		}, requestID)
		return
	}
	writeEnvelopeAPIError(w, &APIError{
		HTTPStatus: http.StatusNotFound,
		Code:       "PANE_NOT_FOUND",
		Message:    "pane not found or outside workspace/agent allowlist",
		Retryable:  false,
	}, requestID)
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

func writeNDJSONFrame(w io.Writer, flusher http.Flusher, canFlush bool, frame any) error {
	raw, err := json.Marshal(frame)
	if err != nil {
		return err
	}
	if _, err := w.Write(append(raw, '\n')); err != nil {
		return err
	}
	if canFlush {
		flusher.Flush()
	}
	return nil
}

func computeLineDelta(prev, cur []string) (string, bool) {
	if len(prev) == len(cur) {
		same := true
		for i := range prev {
			if prev[i] != cur[i] {
				same = false
				break
			}
		}
		if same {
			return "", false
		}
	}
	if len(cur) == 0 {
		return "", false
	}
	if len(prev) == 0 {
		return strings.Join(cur, "\n") + "\n", true
	}
	// Find longest suffix of prev that is a prefix of cur.
	maxOverlap := min(len(prev), len(cur))
	for overlap := maxOverlap; overlap >= 1; overlap-- {
		match := true
		for i := 0; i < overlap; i++ {
			if prev[len(prev)-overlap+i] != cur[i] {
				match = false
				break
			}
		}
		if match {
			appended := cur[overlap:]
			if len(appended) == 0 {
				return "", false
			}
			return strings.Join(appended, "\n") + "\n", true
		}
	}
	return strings.Join(cur, "\n") + "\n", true
}

func equalOSC(a, b herdr.OSC7501Status) bool {
	return a.State == b.State && a.Kind == b.Kind && a.App == b.App && a.ID == b.ID && a.Msg == b.Msg
}

func equalTakeover(a, b herdr.TakeoverState) bool {
	if a.Locked != b.Locked {
		return false
	}
	aID := ""
	if a.LeaseID != nil {
		aID = *a.LeaseID
	}
	bID := ""
	if b.LeaseID != nil {
		bID = *b.LeaseID
	}
	return aID == bID
}
