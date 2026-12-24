package uds

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"airlock/internal/config"
	"airlock/internal/daemon"
	"airlock/internal/herdr"
	"airlock/internal/security"
)

// SecurityTakeoverAdapter bridges internal/security.LeaseManager to internal/uds.Server.
type SecurityTakeoverAdapter struct {
	Manager *security.LeaseManager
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
	if dec.More() {
		return errors.New("trailing JSON data")
	}
	return nil
}

func mapSecurityError(err error) *APIError {
	switch {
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
			Message:    "valid step-up HMAC token and active takeover lease required",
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
			b := bridge
			if b == nil {
				gitRes := herdr.NewCachedExecGitRefResolver(nil, environ)
				b = herdr.NewBridge(
					herdr.NewExecClient(getenv, environ),
					gitRes,
					nil,
					clock.Now,
				)
			}
			rt = herdr.NewRuntimeRouter(nil, b)
		}

		srv := NewServer(ServerOptions{
			ToolVersion:   toolVersion,
			InstanceID:    instanceID,
			Paths:         paths,
			InitialConfig: cfg,
			Router:        rt,
			Takeover:      &SecurityTakeoverAdapter{Manager: manager},
			WatchHub:      hub,
			Now:           clock.Now,
		})
		return srv, srv, nil
	}
}
