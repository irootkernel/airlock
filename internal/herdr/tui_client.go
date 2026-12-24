package herdr

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"airlock/internal/config"
)

// TUISessionEntry describes a named herdr-tui session reported by 'herdr session list --json' and 'status server --json'.
type TUISessionEntry struct {
	Name     string `json:"name"`
	Running  bool   `json:"running"`
	PID      int    `json:"pid"`
	Version  string `json:"version"`
	Protocol int    `json:"protocol,omitempty"`
}

// TUIWorktreeInfo describes WorkspaceInfo.worktree from 'herdr --session <name> api snapshot'.
type TUIWorktreeInfo struct {
	RepoRoot         string `json:"repo_root"`
	CheckoutPath     string `json:"checkout_path"`
	GitCommonDir     string `json:"git_common_dir,omitempty"`
	IsLinkedWorktree bool   `json:"is_linked_worktree,omitempty"`
	Linked           bool   `json:"linked,omitempty"`
	Branch           string `json:"branch,omitempty"`
}

// TUIWorkspaceInfo describes a workspace inside a herdr-tui SessionSnapshot.
type TUIWorkspaceInfo struct {
	ID          string           `json:"id"`
	WorkspaceID string           `json:"workspace_id,omitempty"`
	Name        string           `json:"name"`
	Cwd         string           `json:"cwd,omitempty"`
	Worktree    *TUIWorktreeInfo `json:"worktree,omitempty"`
}

// EffectiveID returns the local workspace identifier (e.g. "w1").
func (w TUIWorkspaceInfo) EffectiveID() string {
	if w.ID != "" {
		return w.ID
	}
	return w.WorkspaceID
}

// TUITabInfo describes a tab inside a herdr-tui SessionSnapshot.
type TUITabInfo struct {
	ID          string   `json:"id"`
	TabID       string   `json:"tab_id,omitempty"`
	WorkspaceID string   `json:"workspace_id,omitempty"`
	Name        string   `json:"name"`
	Title       string   `json:"title,omitempty"`
	Focused     bool     `json:"focused"`
	Active      bool     `json:"active,omitempty"`
	PaneIDs     []string `json:"pane_ids,omitempty"`
}

// EffectiveID returns the local tab identifier (e.g. "w1:t1").
func (t TUITabInfo) EffectiveID() string {
	if t.ID != "" {
		return t.ID
	}
	return t.TabID
}

// EffectiveName returns the tab display name.
func (t TUITabInfo) EffectiveName() string {
	if t.Name != "" {
		return t.Name
	}
	return t.Title
}

// TUIAgentStatus decodes either a bare JSON string ("blocked") or an object ({"state":"blocked",...}).
type TUIAgentStatus struct {
	Present bool
	State   string
	Kind    string
	App     string
	ID      string
	Msg     string
}

// UnmarshalJSON decodes flexible string or object representations of herdr AgentStatus.
func (s *TUIAgentStatus) UnmarshalJSON(raw []byte) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*s = TUIAgentStatus{}
		return nil
	}
	if trimmed[0] == '"' {
		var str string
		if err := json.Unmarshal(trimmed, &str); err != nil {
			return err
		}
		*s = TUIAgentStatus{
			Present: str != "",
			State:   strings.ToLower(strings.TrimSpace(str)),
		}
		return nil
	}
	var obj struct {
		State     string `json:"state"`
		Status    string `json:"status"`
		Kind      string `json:"kind"`
		BlockKind string `json:"block_kind"`
		App       string `json:"app"`
		Agent     string `json:"agent"`
		ID        string `json:"id"`
		Msg       string `json:"msg"`
		Message   string `json:"message"`
		Reason    string `json:"reason"`
	}
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return err
	}
	st := obj.State
	if st == "" {
		st = obj.Status
	}
	kind := obj.Kind
	if kind == "" {
		kind = obj.BlockKind
	}
	app := obj.App
	if app == "" {
		app = obj.Agent
	}
	msg := obj.Msg
	if msg == "" {
		msg = obj.Message
	}
	if msg == "" {
		msg = obj.Reason
	}
	*s = TUIAgentStatus{
		Present: true,
		State:   strings.ToLower(strings.TrimSpace(st)),
		Kind:    kind,
		App:     app,
		ID:      obj.ID,
		Msg:     msg,
	}
	return nil
}

// TUIPaneInfo describes a pane inside a herdr-tui SessionSnapshot.
type TUIPaneInfo struct {
	ID              string            `json:"id"`
	PaneID          string            `json:"pane_id,omitempty"`
	WorkspaceID     string            `json:"workspace_id,omitempty"`
	TabID           string            `json:"tab_id,omitempty"`
	Name            string            `json:"name"`
	Title           string            `json:"title,omitempty"`
	Cwd             string            `json:"cwd"`
	ForegroundCwd   string            `json:"foreground_cwd,omitempty"`
	State           string            `json:"state,omitempty"`
	Lifecycle       string            `json:"lifecycle,omitempty"`
	Agent           string            `json:"agent,omitempty"`
	AgentStatus     TUIAgentStatus    `json:"agent_status"`
	AgentSessionKey string            `json:"agent_session_key,omitempty"`
	SessionKey      string            `json:"session_key,omitempty"`
	ContextRefs     []string          `json:"context_refs,omitempty"`
	Labels          map[string]string `json:"labels,omitempty"`
}

// EffectiveID returns the local pane identifier (e.g. "w1:p1").
func (p TUIPaneInfo) EffectiveID() string {
	if p.ID != "" {
		return p.ID
	}
	return p.PaneID
}

// EffectiveName returns the pane display name.
func (p TUIPaneInfo) EffectiveName() string {
	if p.Name != "" {
		return p.Name
	}
	return p.Title
}

// EffectiveSessionKey returns the agent session key used in deterministic pane_generation derivation.
func (p TUIPaneInfo) EffectiveSessionKey() string {
	if p.AgentSessionKey != "" {
		return p.AgentSessionKey
	}
	return p.SessionKey
}

// TUIAgentInfo describes an agent entry in SessionSnapshot.agents[].
type TUIAgentInfo struct {
	PaneID          string         `json:"pane_id"`
	Agent           string         `json:"agent,omitempty"`
	App             string         `json:"app,omitempty"`
	Status          TUIAgentStatus `json:"status"`
	State           string         `json:"state,omitempty"`
	Kind            string         `json:"kind,omitempty"`
	BlockKind       string         `json:"block_kind,omitempty"`
	ID              string         `json:"id,omitempty"`
	Msg             string         `json:"msg,omitempty"`
	Message         string         `json:"message,omitempty"`
	Reason          string         `json:"reason,omitempty"`
	AgentSessionKey string         `json:"agent_session_key,omitempty"`
	SessionKey      string         `json:"session_key,omitempty"`
}

// TUISessionSnapshot represents the output of 'herdr --session <name> api snapshot'.
type TUISessionSnapshot struct {
	Workspaces []TUIWorkspaceInfo `json:"workspaces"`
	Tabs       []TUITabInfo       `json:"tabs"`
	Panes      []TUIPaneInfo      `json:"panes"`
	Agents     []TUIAgentInfo     `json:"agents,omitempty"`
	Layouts    []json.RawMessage  `json:"layouts,omitempty"`
}

// TUICreateRequest specifies parameters for non-focused pane/tab/workspace creation in herdr-tui.
type TUICreateRequest struct {
	SessionName      string
	Mode             string // "split-right" | "split-down" | "new-tab" | "new-workspace"
	LocalWorkspaceID string
	LocalTargetPane  string
	Cwd              string
	Name             string
	Command          []string
}

// TUIClient abstracts non-destructive interactions with herdr-tui (herdr 0.9.5+, protocol 22).
type TUIClient interface {
	ListSessions(ctx context.Context) ([]TUISessionEntry, error)
	Snapshot(ctx context.Context, sessionName string) (TUISessionSnapshot, error)
	ReadScrollback(ctx context.Context, sessionName, localPaneID string, lines int) ([]string, error)
	SendInput(ctx context.Context, sessionName, localPaneID string, data []byte) error
	ResizePane(ctx context.Context, sessionName, localPaneID string, cols, rows int) error
	CreatePane(ctx context.Context, req TUICreateRequest) (string, error)
}

// TUIExecClient invokes the local herdr executable (or AIRLOCK_HERDR_BIN override) non-invasively with AQUARIUM_CONTEXT stripped.
type TUIExecClient struct {
	Getenv   func(string) string
	Environ  func() []string
	LookPath func(string) (string, error)
	Timeout  time.Duration
}

// NewTUIExecClient constructs a non-destructive CLI adapter for herdr-tui (herdr 0.9.5+).
func NewTUIExecClient(getenv func(string) string, environ func() []string) *TUIExecClient {
	if getenv == nil {
		getenv = os.Getenv
	}
	if environ == nil {
		environ = os.Environ
	}
	return &TUIExecClient{
		Getenv:   getenv,
		Environ:  environ,
		LookPath: exec.LookPath,
		Timeout:  3 * time.Second,
	}
}

func (c *TUIExecClient) resolveBinary() (string, error) {
	bin := c.Getenv("AIRLOCK_HERDR_BIN")
	if bin == "" {
		bin = "herdr"
	}
	look := c.LookPath
	if look == nil {
		look = exec.LookPath
	}
	resolved, err := look(bin)
	if err != nil || resolved == "" {
		return "", ErrUnavailable
	}
	return resolved, nil
}

func isForbiddenHerdrInvocation(args []string) bool {
	// Strip leading global '--session <name>' or '--session=<name>' flags before inspecting subcommands.
	i := 0
	for i < len(args) {
		if args[i] == "--session" && i+1 < len(args) {
			i += 2
			continue
		}
		if strings.HasPrefix(args[i], "--session=") {
			i++
			continue
		}
		break
	}
	rem := args[i:]
	if len(rem) == 0 {
		return false
	}
	switch rem[0] {
	case "kill", "close", "stop", "delete":
		return true
	case "server":
		return len(rem) < 2 || rem[1] != "status"
	case "session":
		if len(rem) >= 2 {
			switch rem[1] {
			case "stop", "delete", "kill", "close", "start", "new", "create":
				return true
			}
		}
	case "workspace", "tab", "pane":
		if len(rem) >= 2 {
			switch rem[1] {
			case "close", "delete", "kill", "rm":
				return true
			}
		}
	}
	return false
}

func (c *TUIExecClient) runHerdr(ctx context.Context, args ...string) ([]byte, string, error) {
	if isForbiddenHerdrInvocation(args) {
		return nil, "", errors.New("forbidden invasive herdr command blocked by airlock safety guard")
	}
	bin, err := c.resolveBinary()
	if err != nil {
		return nil, "", err
	}

	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, bin, args...)
	cmd.Env = config.StripAquariumContextEnv(c.Environ())
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errText := strings.TrimSpace(stderr.String())
		return stdout.Bytes(), errText, fmt.Errorf("herdr %s failed: %w (%s)", strings.Join(args, " "), err, errText)
	}
	return stdout.Bytes(), strings.TrimSpace(stderr.String()), nil
}

type rawTUISessionItem struct {
	Name            string `json:"name"`
	Session         string `json:"session"`
	SessionName     string `json:"session_name"`
	Running         *bool  `json:"running"`
	Alive           *bool  `json:"alive"`
	Status          string `json:"status"`
	State           string `json:"state"`
	PID             int    `json:"pid"`
	ServerPID       int    `json:"server_pid"`
	Version         string `json:"version"`
	ServerVersion   string `json:"server_version"`
	Protocol        int    `json:"protocol"`
	ProtocolVersion int    `json:"protocol_version"`
}

func (r rawTUISessionItem) effectiveName() string {
	if r.Name != "" {
		return r.Name
	}
	if r.SessionName != "" {
		return r.SessionName
	}
	return r.Session
}

func (r rawTUISessionItem) explicitlyStopped() bool {
	if r.Running != nil && !*r.Running {
		return true
	}
	if r.Alive != nil && !*r.Alive {
		return true
	}
	st := strings.ToLower(strings.TrimSpace(r.Status))
	if st == "" {
		st = strings.ToLower(strings.TrimSpace(r.State))
	}
	switch st {
	case "stopped", "dead", "exited", "inactive", "offline":
		return true
	default:
		return false
	}
}

func (c *TUIExecClient) probeServerStatus(ctx context.Context, sessionName string) (TUISessionEntry, bool) {
	out, _, err := c.runHerdr(ctx, "--session", sessionName, "status", "server", "--json")
	if err != nil {
		return TUISessionEntry{}, false
	}
	var raw struct {
		Running  *bool  `json:"running"`
		Status   string `json:"status"`
		PID      int    `json:"pid"`
		Version  string `json:"version"`
		Protocol int    `json:"protocol"`
		Server   *struct {
			Running  *bool  `json:"running"`
			PID      int    `json:"pid"`
			Version  string `json:"version"`
			Protocol int    `json:"protocol"`
		} `json:"server"`
	}
	if err := json.Unmarshal(out, &raw); err != nil {
		return TUISessionEntry{}, false
	}
	running := true
	if raw.Running != nil {
		running = *raw.Running
	} else if raw.Server != nil && raw.Server.Running != nil {
		running = *raw.Server.Running
	} else if strings.EqualFold(raw.Status, "stopped") || strings.EqualFold(raw.Status, "dead") {
		running = false
	}
	if !running {
		return TUISessionEntry{}, false
	}
	pid := raw.PID
	ver := raw.Version
	proto := raw.Protocol
	if raw.Server != nil {
		if pid == 0 {
			pid = raw.Server.PID
		}
		if ver == "" {
			ver = raw.Server.Version
		}
		if proto == 0 {
			proto = raw.Server.Protocol
		}
	}
	return TUISessionEntry{
		Name:     sessionName,
		Running:  true,
		PID:      pid,
		Version:  ver,
		Protocol: proto,
	}, true
}

// ListSessions discovers active named herdr-tui sessions without auto-starting stopped servers.
func (c *TUIExecClient) ListSessions(ctx context.Context) ([]TUISessionEntry, error) {
	out, _, err := c.runHerdr(ctx, "session", "list", "--json")
	if err != nil {
		return nil, ErrUnavailable
	}

	var items []rawTUISessionItem
	trimmed := bytes.TrimSpace(out)
	if len(trimmed) == 0 {
		return nil, ErrUnavailable
	}
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return nil, fmt.Errorf("decode herdr session list --json: %w", err)
		}
	} else {
		var wrapper struct {
			Sessions []rawTUISessionItem `json:"sessions"`
		}
		if err := json.Unmarshal(trimmed, &wrapper); err != nil {
			return nil, fmt.Errorf("decode herdr session list --json: %w", err)
		}
		items = wrapper.Sessions
	}

	live := make([]TUISessionEntry, 0, len(items))
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		name := strings.TrimSpace(item.effectiveName())
		if !IsValidSimpleSegment(name) || item.explicitlyStopped() {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}

		probed, ok := c.probeServerStatus(ctx, name)
		if !ok {
			continue
		}
		if probed.PID == 0 {
			if item.PID != 0 {
				probed.PID = item.PID
			} else {
				probed.PID = item.ServerPID
			}
		}
		if probed.Version == "" {
			if item.Version != "" {
				probed.Version = item.Version
			} else {
				probed.Version = item.ServerVersion
			}
		}
		if probed.Protocol == 0 {
			if item.Protocol != 0 {
				probed.Protocol = item.Protocol
			} else {
				probed.Protocol = item.ProtocolVersion
			}
		}
		live = append(live, probed)
	}
	if len(live) == 0 {
		return nil, ErrUnavailable
	}
	return live, nil
}

// Snapshot queries 'herdr --session <sessionName> api snapshot' after verifying the session server is running.
func (c *TUIExecClient) Snapshot(ctx context.Context, sessionName string) (TUISessionSnapshot, error) {
	if !IsValidSimpleSegment(sessionName) {
		return TUISessionSnapshot{}, ErrSessionNotFound
	}
	if _, ok := c.probeServerStatus(ctx, sessionName); !ok {
		return TUISessionSnapshot{}, ErrSessionNotFound
	}
	out, _, err := c.runHerdr(ctx, "--session", sessionName, "api", "snapshot")
	if err != nil {
		return TUISessionSnapshot{}, ErrSessionNotFound
	}
	var snap TUISessionSnapshot
	if err := json.Unmarshal(out, &snap); err != nil {
		return TUISessionSnapshot{}, fmt.Errorf("decode herdr api snapshot: %w", err)
	}
	return snap, nil
}

// ReadScrollback queries 'herdr --session <name> pane read <localPaneID> --source recent-unwrapped --lines <N>'.
func (c *TUIExecClient) ReadScrollback(ctx context.Context, sessionName, localPaneID string, lines int) ([]string, error) {
	if !IsValidSimpleSegment(sessionName) || !IsValidLocalSubID(localPaneID) {
		return nil, ErrPaneNotFound
	}
	if lines <= 0 {
		lines = 200
	}
	if _, ok := c.probeServerStatus(ctx, sessionName); !ok {
		return nil, ErrPaneNotFound
	}
	out, _, err := c.runHerdr(
		ctx,
		"--session", sessionName,
		"pane", "read", localPaneID,
		"--source", "recent-unwrapped",
		"--lines", strconv.Itoa(lines),
	)
	if err != nil {
		return nil, ErrPaneNotFound
	}

	trimmed := bytes.TrimSpace(out)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var payload struct {
			Lines []string `json:"lines"`
			Text  *string  `json:"text"`
		}
		if json.Unmarshal(trimmed, &payload) == nil {
			if payload.Lines != nil {
				res := payload.Lines
				if len(res) > lines {
					res = res[len(res)-lines:]
				}
				return res, nil
			}
			if payload.Text != nil {
				return splitScrollbackText(*payload.Text, lines), nil
			}
		}
	}
	return splitScrollbackText(string(out), lines), nil
}

func splitScrollbackText(raw string, maxLines int) []string {
	text := strings.TrimSuffix(raw, "\n")
	if text == "" {
		return []string{}
	}
	rawLines := strings.Split(text, "\n")
	for i := range rawLines {
		rawLines[i] = strings.TrimSuffix(rawLines[i], "\r")
	}
	if maxLines > 0 && len(rawLines) > maxLines {
		rawLines = rawLines[len(rawLines)-maxLines:]
	}
	return rawLines
}

// SendInput relays logical control/navigation keys via 'pane send-keys' and literal UTF-8 text via 'pane send-text'
// without ever injecting an unrequested trailing Enter.
func (c *TUIExecClient) SendInput(ctx context.Context, sessionName, localPaneID string, data []byte) error {
	if !IsValidSimpleSegment(sessionName) || !IsValidLocalSubID(localPaneID) {
		return ErrPaneNotFound
	}
	segments := TokenizeTerminalInput(data)
	for _, seg := range segments {
		if seg.Text != "" {
			var args []string
			if strings.HasPrefix(seg.Text, "-") {
				args = []string{"--session", sessionName, "pane", "send-text", "--", localPaneID, seg.Text}
			} else {
				args = []string{"--session", sessionName, "pane", "send-text", localPaneID, seg.Text}
			}
			if _, _, err := c.runHerdr(ctx, args...); err != nil {
				return err
			}
		}
		if len(seg.Keys) > 0 {
			args := make([]string, 0, 5+len(seg.Keys))
			args = append(args, "--session", sessionName, "pane", "send-keys", localPaneID)
			args = append(args, seg.Keys...)
			if _, _, err := c.runHerdr(ctx, args...); err != nil {
				return err
			}
		}
	}
	return nil
}

// ResizePane invokes 'herdr --session <name> terminal session control --takeover --cols <C> --rows <R> <localPaneID>',
// returning ErrTargetIncompatible when constrained by TUI split geometry or unsupported takeover control.
func (c *TUIExecClient) ResizePane(ctx context.Context, sessionName, localPaneID string, cols, rows int) error {
	if !IsValidSimpleSegment(sessionName) || !IsValidLocalSubID(localPaneID) {
		return ErrPaneNotFound
	}
	if _, ok := c.probeServerStatus(ctx, sessionName); !ok {
		return ErrUnavailable
	}
	_, stderr, err := c.runHerdr(
		ctx,
		"--session", sessionName,
		"terminal", "session", "control",
		"--takeover",
		"--cols", strconv.Itoa(cols),
		"--rows", strconv.Itoa(rows),
		localPaneID,
	)
	if err != nil {
		lower := strings.ToLower(stderr)
		if strings.Contains(lower, "not found") && strings.Contains(lower, "pane") {
			return ErrPaneNotFound
		}
		return ErrTargetIncompatible
	}
	return nil
}

// CreatePane spawns a new non-focused pane, tab, or workspace in herdr-tui and returns the created local pane ID (if reported).
func (c *TUIExecClient) CreatePane(ctx context.Context, req TUICreateRequest) (string, error) {
	if !IsValidSimpleSegment(req.SessionName) {
		return "", ErrSessionNotFound
	}
	if _, ok := c.probeServerStatus(ctx, req.SessionName); !ok {
		return "", ErrSessionNotFound
	}

	var args []string
	switch req.Mode {
	case "split-right", "split-down":
		dir := "right"
		if req.Mode == "split-down" {
			dir = "down"
		}
		args = []string{
			"--session", req.SessionName,
			"pane", "split", req.LocalTargetPane,
			"--direction", dir,
			"--no-focus",
			"--cwd", req.Cwd,
		}
	case "new-tab":
		args = []string{
			"--session", req.SessionName,
			"tab", "create",
			"--workspace", req.LocalWorkspaceID,
			"--no-focus",
			"--cwd", req.Cwd,
		}
	case "new-workspace":
		args = []string{
			"--session", req.SessionName,
			"workspace", "create",
			"--no-focus",
			"--cwd", req.Cwd,
		}
	default:
		return "", ErrTargetIncompatible
	}

	if req.Name != "" {
		args = append(args, "--name", req.Name)
	}
	args = append(args, "--json")
	if len(req.Command) > 0 {
		args = append(args, "--")
		args = append(args, req.Command...)
	}

	out, _, err := c.runHerdr(ctx, args...)
	if err != nil {
		return "", err
	}
	return extractCreatedLocalPaneID(out), nil
}

func extractCreatedLocalPaneID(out []byte) string {
	trimmed := strings.TrimSpace(string(out))
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, "{") {
		var payload struct {
			PaneID string `json:"pane_id"`
			ID     string `json:"id"`
			Pane   *struct {
				PaneID string `json:"pane_id"`
				ID     string `json:"id"`
			} `json:"pane"`
		}
		if json.Unmarshal([]byte(trimmed), &payload) == nil {
			if payload.Pane != nil {
				if IsValidLocalSubID(payload.Pane.PaneID) {
					return payload.Pane.PaneID
				}
				if IsValidLocalSubID(payload.Pane.ID) {
					return payload.Pane.ID
				}
			}
			if IsValidLocalSubID(payload.PaneID) {
				return payload.PaneID
			}
			if strings.Contains(payload.ID, ":p") && IsValidLocalSubID(payload.ID) {
				return payload.ID
			}
		}
		return ""
	}
	if IsValidLocalSubID(trimmed) {
		return trimmed
	}
	return ""
}
