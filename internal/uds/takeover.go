package uds

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"airlock/internal/config"
	"airlock/internal/daemon"
	"airlock/internal/herdr"
	"airlock/internal/security"
)

// SecurityTakeoverAdapter bridges internal/security.LeaseManager to internal/uds.Server.
type SecurityTakeoverAdapter struct {
	Manager *security.LeaseManager
	Getenv  func(string) string
}

// LookupState translates security.TakeoverSnapshot into herdr.TakeoverState.
func (a *SecurityTakeoverAdapter) LookupState(paneID string, paneGeneration uint64) herdr.TakeoverState {
	snap := a.Manager.Lookup(paneID, paneGeneration)
	return herdr.TakeoverState{
		Locked:    snap.Locked,
		LeaseID:   snap.LeaseID,
		ExpiresAt: snap.ExpiresAt,
	}
}

// HandleAcquire executes POST /api/v1/panes/{pane_id}/takeover.
func (a *SecurityTakeoverAdapter) HandleAcquire(
	_ context.Context,
	pane herdr.PaneSummary,
	headers RequestHeaders,
	body []byte,
	remoteEnabled bool,
) (any, *APIError) {
	var req struct {
		PaneGeneration *uint64 `json:"pane_generation"`
		StepupToken    *string `json:"stepup_token"`
		ForcePreempt   bool    `json:"force_preempt"`
	}
	if err := decodeStrictJSON(body, &req); err != nil {
		return nil, invalidReq("invalid takeover acquire JSON payload")
	}
	if req.PaneGeneration == nil || *req.PaneGeneration == 0 {
		return nil, invalidReq("pane_generation is required")
	}
	if req.StepupToken == nil {
		return nil, mapSecurityError(security.ErrStepupRequired)
	}

	lease, err := a.Manager.Acquire(security.AcquireParams{
		PaneID:                pane.PaneID,
		RequestedGeneration:   *req.PaneGeneration,
		LiveGeneration:        pane.PaneGeneration,
		StepupToken:           *req.StepupToken,
		ForcePreempt:          req.ForcePreempt,
		HeaderPrincipalRef:    headers.PrincipalRef,
		HeaderOrigin:          headers.Origin,
		RemoteTerminalEnabled: remoteEnabled,
	})
	if err != nil {
		return nil, mapSecurityError(err)
	}

	return map[string]any{
		"lease_id":        lease.LeaseID,
		"pane_id":         lease.PaneID,
		"pane_generation": lease.PaneGeneration,
		"expires_at":      lease.ExpiresAt.UTC().Format(time.RFC3339),
	}, nil
}

// HandleRelease executes DELETE /api/v1/panes/{pane_id}/takeover.
func (a *SecurityTakeoverAdapter) HandleRelease(
	_ context.Context,
	paneID string,
	headers RequestHeaders,
	body []byte,
) (any, *APIError) {
	var req struct {
		LeaseID string `json:"lease_id"`
	}
	if len(bytes.TrimSpace(body)) > 0 {
		if err := decodeStrictJSON(body, &req); err != nil {
			return nil, invalidReq("invalid takeover release JSON payload")
		}
	}

	released, err := a.Manager.Release(paneID, req.LeaseID, headers.PrincipalRef)
	if err != nil {
		return nil, mapSecurityError(err)
	}
	return map[string]any{
		"pane_id":  paneID,
		"released": released,
	}, nil
}

// HandleInput executes POST /api/v1/panes/{pane_id}/input (1..4096 decoded bytes, zero buffering/replay).
func (a *SecurityTakeoverAdapter) HandleInput(
	_ context.Context,
	pane herdr.PaneSummary,
	headers RequestHeaders,
	body []byte,
	remoteEnabled bool,
	sendFn func([]byte) error,
) (any, *APIError) {
	var req struct {
		LeaseID        *string `json:"lease_id"`
		PaneGeneration *uint64 `json:"pane_generation"`
		StepupToken    *string `json:"stepup_token"`
		DataB64        *string `json:"data_b64"`
	}
	if err := decodeStrictJSON(body, &req); err != nil {
		return nil, invalidReq("invalid pane.input JSON payload")
	}
	if req.PaneGeneration == nil || *req.PaneGeneration == 0 {
		return nil, invalidReq("pane_generation is required")
	}
	if req.DataB64 == nil {
		return nil, invalidReq("data_b64 is required")
	}
	decoded, b64Err := base64.StdEncoding.DecodeString(*req.DataB64)
	if b64Err != nil || len(decoded) < 1 || len(decoded) > 4096 {
		return nil, invalidReq("data_b64 must decode to 1..4096 bytes of standard base64")
	}
	if req.LeaseID == nil || req.StepupToken == nil {
		return nil, mapSecurityError(security.ErrStepupRequired)
	}

	lease, err := a.Manager.VerifyActiveMutation(security.MutationAuthParams{
		PaneID:                pane.PaneID,
		LeaseID:               *req.LeaseID,
		RequestedGeneration:   *req.PaneGeneration,
		LiveGeneration:        pane.PaneGeneration,
		StepupToken:           *req.StepupToken,
		HeaderPrincipalRef:    headers.PrincipalRef,
		HeaderOrigin:          headers.Origin,
		RemoteTerminalEnabled: remoteEnabled,
	})
	if err != nil {
		return nil, mapSecurityError(err)
	}

	if sendErr := sendFn(decoded); sendErr != nil {
		return nil, mapHerdrError(sendErr)
	}
	_ = a.Manager.RecordInputRelayed(lease, len(decoded))
	return map[string]any{
		"pane_id":    pane.PaneID,
		"lease_id":   lease.LeaseID,
		"byte_count": len(decoded),
	}, nil
}

// HandleResize executes POST /api/v1/panes/{pane_id}/resize (cols 20..500, rows 5..200).
func (a *SecurityTakeoverAdapter) HandleResize(
	_ context.Context,
	pane herdr.PaneSummary,
	headers RequestHeaders,
	body []byte,
	remoteEnabled bool,
	resizeFn func(cols, rows int) error,
) (any, *APIError) {
	var req struct {
		LeaseID        *string `json:"lease_id"`
		PaneGeneration *uint64 `json:"pane_generation"`
		StepupToken    *string `json:"stepup_token"`
		Cols           *int    `json:"cols"`
		Rows           *int    `json:"rows"`
	}
	if err := decodeStrictJSON(body, &req); err != nil {
		return nil, invalidReq("invalid pane.resize JSON payload")
	}
	if req.PaneGeneration == nil || *req.PaneGeneration == 0 {
		return nil, invalidReq("pane_generation is required")
	}
	if req.Cols == nil || *req.Cols < 20 || *req.Cols > 500 || req.Rows == nil || *req.Rows < 5 || *req.Rows > 200 {
		return nil, invalidReq("cols must be in 20..500 and rows must be in 5..200")
	}
	if req.LeaseID == nil || req.StepupToken == nil {
		return nil, mapSecurityError(security.ErrStepupRequired)
	}

	lease, err := a.Manager.VerifyActiveMutation(security.MutationAuthParams{
		PaneID:                pane.PaneID,
		LeaseID:               *req.LeaseID,
		RequestedGeneration:   *req.PaneGeneration,
		LiveGeneration:        pane.PaneGeneration,
		StepupToken:           *req.StepupToken,
		HeaderPrincipalRef:    headers.PrincipalRef,
		HeaderOrigin:          headers.Origin,
		RemoteTerminalEnabled: remoteEnabled,
	})
	if err != nil {
		return nil, mapSecurityError(err)
	}

	if rszErr := resizeFn(*req.Cols, *req.Rows); rszErr != nil {
		return nil, mapHerdrError(rszErr)
	}
	_ = a.Manager.RecordResizeRelayed(lease, *req.Cols, *req.Rows)
	return map[string]any{
		"pane_id":  pane.PaneID,
		"lease_id": lease.LeaseID,
		"cols":     *req.Cols,
		"rows":     *req.Rows,
	}, nil
}

// HandleCreate executes POST /api/v1/panes (pane.create) enforcing 1:1 6-field HMAC binding,
// anchored cwd inheritance validation, one-time nonce consumption, and redacted pane_created audit logging.
func (a *SecurityTakeoverAdapter) HandleCreate(
	_ context.Context,
	headers RequestHeaders,
	body []byte,
	remoteEnabled bool,
	createFn func(herdr.CreatePaneParams) (herdr.PaneSummary, error),
) (any, *APIError) {
	var req struct {
		SessionID    *string  `json:"session_id"`
		WorkspaceID  string   `json:"workspace_id"`
		TargetPaneID string   `json:"target_pane_id"`
		Mode         string   `json:"mode"`
		Cwd          string   `json:"cwd"`
		Name         string   `json:"name"`
		Command      []string `json:"command"`
		StepupToken  *string  `json:"stepup_token"`
	}
	if err := decodeStrictJSON(body, &req); err != nil {
		return nil, invalidReq("invalid pane.create JSON payload")
	}
	if req.SessionID == nil || *req.SessionID == "" {
		return nil, invalidReq("session_id is required")
	}
	_, canonicalSessionID, sessErr := herdr.NormalizeSessionID(*req.SessionID)
	if sessErr != nil {
		return nil, invalidReq("invalid session_id")
	}
	if req.WorkspaceID != "" {
		if _, _, _, err := herdr.ParseWorkspaceID(req.WorkspaceID); err != nil {
			return nil, invalidReq("invalid workspace_id")
		}
	}
	if req.TargetPaneID != "" {
		if _, err := herdr.ParsePaneID(req.TargetPaneID); err != nil {
			return nil, invalidReq("invalid target_pane_id")
		}
	}
	if len(req.Name) > 128 || strings.HasPrefix(req.Name, "-") || hasControlChars(req.Name) {
		return nil, invalidReq("invalid pane name")
	}
	if len(req.Command) > 64 {
		return nil, invalidReq("command exceeds 64 arguments")
	}
	for _, arg := range req.Command {
		if strings.ContainsRune(arg, 0) {
			return nil, invalidReq("command contains NUL byte")
		}
	}

	normalizedMode := req.Mode
	if normalizedMode == "" {
		normalizedMode = "background"
	}
	switch normalizedMode {
	case "split-right", "split-down", "new-tab", "new-workspace", "background":
	default:
		return nil, invalidReq("unsupported pane.create mode")
	}

	normalizedCmd := req.Command
	if normalizedCmd == nil {
		normalizedCmd = []string{}
	}

	if req.StepupToken == nil || *req.StepupToken == "" {
		return nil, mapSecurityError(security.ErrStepupRequired)
	}

	claims, err := a.Manager.VerifyCreate(security.VerifyCreateParams{
		Token:                 *req.StepupToken,
		ExpectedSessionID:     canonicalSessionID,
		ExpectedWorkspaceID:   req.WorkspaceID,
		ExpectedTargetPaneID:  req.TargetPaneID,
		ExpectedMode:          normalizedMode,
		ExpectedCwd:           req.Cwd,
		ExpectedCommand:       normalizedCmd,
		HeaderPrincipalRef:    headers.PrincipalRef,
		HeaderOrigin:          headers.Origin,
		RemoteTerminalEnabled: remoteEnabled,
		DeferNonceConsume:     true,
	})
	if err != nil {
		return nil, mapSecurityError(err)
	}

	createdPane, createErr := createFn(herdr.CreatePaneParams{
		SessionID:    canonicalSessionID,
		WorkspaceID:  req.WorkspaceID,
		TargetPaneID: req.TargetPaneID,
		Mode:         normalizedMode,
		Cwd:          req.Cwd,
		Name:         req.Name,
		Command:      normalizedCmd,
		BeforeSpawn: func() error {
			return a.Manager.ConsumeCreateNonce(claims.Nonce, claims.ExpiresAt)
		},
	})
	if createErr != nil {
		return nil, mapHerdrError(createErr)
	}

	_ = a.Manager.RecordPaneCreated(
		createdPane.PaneID,
		createdPane.PaneGeneration,
		createdPane.SessionID,
		claims.PrincipalRef,
		claims.Origin,
	)
	return map[string]any{
		"pane": createdPane,
	}, nil
}

// HandleSessionCreate executes POST /api/v1/sessions (session.create) enforcing 1:1 HMAC binding,
// <= 103-byte socket path budget validation, one-time nonce consumption, and redacted session_created audit logging.
func (a *SecurityTakeoverAdapter) HandleSessionCreate(
	_ context.Context,
	headers RequestHeaders,
	body []byte,
	remoteEnabled bool,
	createFn func(herdr.CreateSessionParams) (herdr.SessionSummary, error),
) (any, *APIError) {
	var req struct {
		SessionName *string `json:"session_name"`
		StepupToken *string `json:"stepup_token"`
	}
	if err := decodeStrictJSON(body, &req); err != nil {
		return nil, invalidReq("invalid session.create JSON payload")
	}
	if req.SessionName == nil || !herdr.IsValidSessionName(*req.SessionName) {
		return nil, invalidReq("invalid session_name")
	}
	if req.StepupToken == nil || *req.StepupToken == "" {
		return nil, mapSecurityError(security.ErrStepupRequired)
	}

	getenv := a.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	stateDir, sdErr := herdr.ResolveHerdrCoreStateDir(getenv)
	if sdErr != nil {
		return nil, invalidReq(sdErr.Error())
	}
	sockPath, spErr := herdr.SessionSocketPath(stateDir, *req.SessionName)
	if spErr != nil {
		return nil, invalidReq(spErr.Error())
	}

	claims, err := a.Manager.VerifySessionCreate(security.VerifySessionCreateParams{
		Token:                 *req.StepupToken,
		ExpectedSessionName:   *req.SessionName,
		ResolvedSocketPath:    sockPath,
		HeaderPrincipalRef:    headers.PrincipalRef,
		HeaderOrigin:          headers.Origin,
		RemoteTerminalEnabled: remoteEnabled,
		DeferNonceConsume:     true,
	})
	if err != nil {
		return nil, mapSecurityError(err)
	}

	created, createErr := createFn(herdr.CreateSessionParams{
		SessionName: *req.SessionName,
		BeforeMutate: func() error {
			return a.Manager.ConsumeNonce(claims.Nonce, claims.ExpiresAt)
		},
	})
	if createErr != nil {
		return nil, mapHerdrError(createErr)
	}

	if auditErr := a.Manager.RecordSessionCreated(created.SessionID, claims.PrincipalRef, claims.Origin); auditErr != nil {
		_, _ = os.Stderr.WriteString("airlock: session_created audit write failed: " + auditErr.Error() + "\n")
		return nil, &APIError{
			HTTPStatus: http.StatusInternalServerError,
			Code:       "AUDIT_WRITE_FAILED",
			Message:    "session created, but audit log write failed",
			Retryable:  false,
		}
	}
	return map[string]any{
		"session": created,
	}, nil
}

// HandleSessionDelete executes DELETE /api/v1/sessions/{session_id} (session.delete), unconditionally rejecting
// default sessions before any body, token, probe, or filesystem access, then enforcing 1:1 HMAC binding and nonce consumption.
func (a *SecurityTakeoverAdapter) HandleSessionDelete(
	_ context.Context,
	rawSessionID string,
	headers RequestHeaders,
	body []byte,
	remoteEnabled bool,
	deleteFn func(herdr.DeleteSessionParams) (herdr.DeleteSessionResult, error),
) (any, *APIError) {
	if security.IsDefaultSessionIdentifier(rawSessionID) {
		return nil, mapSecurityError(security.ErrDefaultSessionProtected)
	}
	sessName, canonID, normErr := herdr.NormalizeSessionID(rawSessionID)
	if normErr != nil {
		return nil, invalidReq("invalid session_id")
	}
	if security.IsDefaultSessionIdentifier(sessName) || security.IsDefaultSessionIdentifier(canonID) {
		return nil, mapSecurityError(security.ErrDefaultSessionProtected)
	}

	var req struct {
		Mode        string  `json:"mode"`
		Force       bool    `json:"force"`
		StepupToken *string `json:"stepup_token"`
	}
	if len(bytes.TrimSpace(body)) > 0 {
		if err := decodeStrictJSON(body, &req); err != nil {
			return nil, invalidReq("invalid session.delete JSON payload")
		}
	}
	mode := req.Mode
	if mode == "" {
		mode = "purge"
	}
	if mode != "park" && mode != "purge" {
		return nil, invalidReq("mode must be 'park' or 'purge'")
	}
	if req.StepupToken == nil || *req.StepupToken == "" {
		return nil, mapSecurityError(security.ErrStepupRequired)
	}

	claims, err := a.Manager.VerifySessionDelete(security.VerifySessionDeleteParams{
		Token:                 *req.StepupToken,
		ExpectedSessionID:     canonID,
		ExpectedMode:          mode,
		ExpectedForce:         req.Force,
		HeaderPrincipalRef:    headers.PrincipalRef,
		HeaderOrigin:          headers.Origin,
		RemoteTerminalEnabled: remoteEnabled,
		DeferNonceConsume:     true,
	})
	if err != nil {
		return nil, mapSecurityError(err)
	}

	res, delErr := deleteFn(herdr.DeleteSessionParams{
		SessionName: sessName,
		Mode:        mode,
		Force:       req.Force,
		BeforeMutate: func() error {
			return a.Manager.ConsumeNonce(claims.Nonce, claims.ExpiresAt)
		},
	})
	if delErr != nil {
		return nil, mapHerdrError(delErr)
	}

	if auditErr := a.Manager.RecordSessionDeleted(res.SessionID, res.Mode, res.Forced, claims.PrincipalRef, claims.Origin); auditErr != nil {
		_, _ = os.Stderr.WriteString("airlock: session_deleted audit write failed: " + auditErr.Error() + "\n")
		return nil, &APIError{
			HTTPStatus: http.StatusInternalServerError,
			Code:       "AUDIT_WRITE_FAILED",
			Message:    "session deleted, but audit log write failed",
			Retryable:  false,
		}
	}
	return map[string]any{
		"session_id": res.SessionID,
		"mode":       res.Mode,
		"forced":     res.Forced,
		"deleted":    res.Deleted,
	}, nil
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// FlushIncompatible delegates policy-tightening lease revocation on service.reload.
func (a *SecurityTakeoverAdapter) FlushIncompatible(_ context.Context, cfg config.Config, isPaneAllowed func(paneID string) bool) {
	a.Manager.FlushIncompatible(cfg.RemoteTerminalEnabled, isPaneAllowed)
}

// Close releases active timers on daemon shutdown.
func (a *SecurityTakeoverAdapter) Close() error {
	return a.Manager.Close()
}

func decodeStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}

func mapSecurityError(err error) *APIError {
	switch {
	case errors.Is(err, security.ErrDefaultSessionProtected):
		return &APIError{
			HTTPStatus: http.StatusForbidden,
			Code:       "DEFAULT_SESSION_PROTECTED",
			Message:    "default herdr-core session cannot be deleted",
			Retryable:  false,
		}
	case errors.Is(err, security.ErrPaneGenerationMismatch):
		return &APIError{
			HTTPStatus: http.StatusConflict,
			Code:       "PANE_GENERATION_MISMATCH",
			Message:    "pane_generation does not match live pane",
			Retryable:  false,
		}
	case errors.Is(err, security.ErrTakeoverLocked):
		return &APIError{
			HTTPStatus: http.StatusConflict,
			Code:       "TAKEOVER_LOCKED",
			Message:    "pane takeover lease is currently held by another client session",
			Retryable:  false,
		}
	case errors.Is(err, security.ErrStepupExpired):
		return &APIError{
			HTTPStatus: http.StatusForbidden,
			Code:       "STEPUP_EXPIRED",
			Message:    "step-up token or takeover lease has expired",
			Retryable:  false,
		}
	case errors.Is(err, security.ErrRemoteTerminalDisabled):
		return &APIError{
			HTTPStatus: http.StatusForbidden,
			Code:       "REMOTE_TERMINAL_DISABLED",
			Message:    "remote terminal takeover is disabled",
			Retryable:  false,
		}
	default:
		return &APIError{
			HTTPStatus: http.StatusForbidden,
			Code:       "STEPUP_REQUIRED",
			Message:    "valid step-up HMAC token required",
			Retryable:  false,
		}
	}
}

// NewDaemonHandlerBuilder wires the complete Gul I1/I2/I3 + stepup.key takeover server into daemon.RunForeground.
func NewDaemonHandlerBuilder(
	toolVersion string,
	getenv func(string) string,
	environ func() []string,
	clock security.Clock,
	bridge *herdr.Bridge,
) daemon.HandlerBuilder {
	return NewDaemonRouterHandlerBuilder(toolVersion, getenv, environ, clock, nil, bridge)
}

// NewDaemonRouterHandlerBuilder wires a dual-runtime RuntimeRouter into daemon.RunForeground.
func NewDaemonRouterHandlerBuilder(
	toolVersion string,
	getenv func(string) string,
	environ func() []string,
	clock security.Clock,
	router *herdr.RuntimeRouter,
	bridge *herdr.Bridge,
) daemon.HandlerBuilder {
	return func(paths config.Paths, instanceID string, stepupKey []byte, cfg config.Config) (http.Handler, io.Closer, error) {
		if clock == nil {
			clock = security.RealClock{}
		}
		verifier, err := security.NewVerifier(stepupKey, clock)
		if err != nil {
			return nil, nil, err
		}
		hub := NewWatchHub()
		audit := security.NewFileAuditLogger(paths.AuditLogPath)
		manager := security.NewLeaseManager(verifier, clock, audit, func(paneID string, paneGeneration uint64, snap security.TakeoverSnapshot) {
			tk := herdr.TakeoverState{
				Locked:    snap.Locked,
				LeaseID:   snap.LeaseID,
				ExpiresAt: snap.ExpiresAt,
			}
			hub.Broadcast(WatchEvent{
				Type:           "status",
				PaneID:         paneID,
				PaneGeneration: paneGeneration,
				Takeover:       &tk,
			})
		})

		rt := router
		if rt == nil {
			if bridge != nil {
				rt = herdr.NewRuntimeRouter(bridge)
			} else {
				rt = herdr.NewDefaultRuntimeRouter(getenv, environ, clock.Now)
			}
		}

		srv := NewServer(ServerOptions{
			ToolVersion:   toolVersion,
			InstanceID:    instanceID,
			Paths:         paths,
			InitialConfig: cfg,
			Router:        rt,
			Takeover:      &SecurityTakeoverAdapter{Manager: manager, Getenv: getenv},
			WatchHub:      hub,
			Now:           clock.Now,
		})
		return srv, srv, nil
	}
}
