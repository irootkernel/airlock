package uds

import (
	"net/http"

	"airlock/internal/tide"
)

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
			"herdr-core-sessions",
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
				"id":          "session.create",
				"method":      "POST",
				"path":        "/sessions",
				"class":       "action",
				"remote":      remote,
				"actor":       "user",
				"idempotency": "none",
				"preconditions": []map[string]string{
					{"in": "body", "name": "session_name"},
					{"in": "body", "name": "stepup_token"},
				},
			},
			{
				"id":          "session.delete",
				"method":      "DELETE",
				"path":        "/sessions/{session_id}",
				"class":       "destructive",
				"remote":      remote,
				"actor":       "user",
				"idempotency": "none",
				"preconditions": []map[string]string{
					{"in": "body", "name": "stepup_token"},
				},
			},
			{
				"id":     "workspaces.list",
				"method": "GET",
				"path":   "/workspaces",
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
				"id":          "pane.create",
				"method":      "POST",
				"path":        "/panes",
				"class":       "action",
				"remote":      remote,
				"actor":       "user",
				"idempotency": "none",
				"preconditions": []map[string]string{
					{"in": "body", "name": "session_id"},
					{"in": "body", "name": "stepup_token"},
				},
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
			{"code": "SESSION_NOT_FOUND", "http_status": 404, "action_class": "target_missing", "retryable": false},
			{"code": "SESSION_ALREADY_RUNNING", "http_status": 409, "action_class": "refresh", "retryable": false},
			{"code": "SESSION_NOT_EMPTY", "http_status": 409, "action_class": "denied", "retryable": false},
			{"code": "SESSION_STOPPED", "http_status": 409, "action_class": "refresh", "retryable": false},
			{"code": "DEFAULT_SESSION_PROTECTED", "http_status": 403, "action_class": "denied", "retryable": false},
			{"code": "AUDIT_WRITE_FAILED", "http_status": 500, "action_class": "operator_repair", "retryable": false},
			{"code": "WORKSPACE_NOT_FOUND", "http_status": 404, "action_class": "target_missing", "retryable": false},
			{"code": "TARGET_INCOMPATIBLE", "http_status": 422, "action_class": "target_incompatible", "retryable": false},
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
