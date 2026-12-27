package herdr

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"airlock/internal/config"
)

var (
	// ErrUnavailable indicates the herdr-core runtime is unreachable.
	ErrUnavailable = errors.New("herdr runtime is unavailable")
	// ErrPaneNotFound indicates the requested pane does not exist in live herdr-core sessions.
	ErrPaneNotFound = errors.New("pane not found")
	// ErrSessionNotFound indicates the requested session does not exist in local herdr-core sessions.
	ErrSessionNotFound = errors.New("session not found")
	// ErrWorkspaceNotFound indicates the requested workspace does not exist in the target session.
	ErrWorkspaceNotFound = errors.New("workspace not found")
	// ErrTargetIncompatible indicates the requested operation or mode is unsupported on the target runtime/pane (422 TARGET_INCOMPATIBLE).
	ErrTargetIncompatible = errors.New("operation is incompatible with target runtime or pane")
	// ErrInvalidPaneID indicates a syntactically invalid pane identifier.
	ErrInvalidPaneID = errors.New("invalid pane_id")
	// ErrInvalidTarget indicates a malformed or mismatched session/workspace/pane creation anchor (400 INVALID_REQUEST).
	ErrInvalidTarget = errors.New("invalid target or working directory")
	// ErrSessionAlreadyRunning indicates the target herdr-core session is already running (409 SESSION_ALREADY_RUNNING).
	ErrSessionAlreadyRunning = errors.New("herdr-core session is already running")
	// ErrSessionStopped indicates the target herdr-core session is stopped (409 SESSION_STOPPED).
	ErrSessionStopped = errors.New("herdr-core session is stopped")
	// ErrSessionNotEmpty indicates the target herdr-core session still has live panes (409 SESSION_NOT_EMPTY).
	ErrSessionNotEmpty = errors.New("herdr-core session still has live panes")
	// ErrDefaultSessionProtected indicates an attempt to delete the protected default herdr-core session (403 DEFAULT_SESSION_PROTECTED).
	ErrDefaultSessionProtected = errors.New("default herdr-core session cannot be deleted")
)

// SessionNotEmptyError reports the live pane count preventing a non-forced session.delete.
type SessionNotEmptyError struct {
	SessionID string
	LivePanes int
}

// Error formats a message containing live_panes for caller and API error reporting.
func (e *SessionNotEmptyError) Error() string {
	return fmt.Sprintf("herdr-core session %s still has live_panes=%d", e.SessionID, e.LivePanes)
}

// Unwrap returns ErrSessionNotEmpty.
func (e *SessionNotEmptyError) Unwrap() error {
	return ErrSessionNotEmpty
}

// CoreInfo describes a running local herdr-core session from socket probe or 'hc server status --json'.
type CoreInfo struct {
	ID      string `json:"id"`
	PID     int    `json:"pid"`
	Version string `json:"version"`
}

// RawStatus represents optional pre-parsed OSC 7501 status fields returned by 'hc ls --json' / 'hc get --json'.
type RawStatus struct {
	State string `json:"state"`
	Kind  string `json:"kind,omitempty"`
	App   string `json:"app,omitempty"`
	ID    string `json:"id,omitempty"`
	Msg   string `json:"msg,omitempty"`
}

// RawForeground describes the active foreground process metadata reported by 'hc get <addr> --json'.
type RawForeground struct {
	Cwd  string   `json:"cwd,omitempty"`
	PID  int      `json:"pid,omitempty"`
	Argv []string `json:"argv,omitempty"`
}

// RawTerminal represents a terminal entry from 'hc ls --json' or 'hc get <addr> --json'.
type RawTerminal struct {
	Address          string            `json:"address"`
	Name             string            `json:"name"`
	State            string            `json:"state"`
	CreatedMs        int64             `json:"created_ms"`
	Cwd              string            `json:"cwd"`
	Foreground       *RawForeground    `json:"foreground,omitempty"`
	Argv             []string          `json:"argv,omitempty"`
	PID              int               `json:"pid"`
	ProgramStartedMs int64             `json:"program_started_ms"`
	Turn             int               `json:"turn"`
	Reported         bool              `json:"reported"`
	Status           *RawStatus        `json:"status"`
	Labels           map[string]string `json:"labels,omitempty"`
}

// EffectiveCwd returns foreground.cwd when present and non-empty, falling back to launch cwd.
func (t RawTerminal) EffectiveCwd() string {
	if t.Foreground != nil && t.Foreground.Cwd != "" {
		return t.Foreground.Cwd
	}
	return t.Cwd
}

// Client abstracts non-starting interactions with herdr-core (hc) sessions.
// Implementations must never start, restart, stop, or kill herdr-core sessions during discovery/reads.
type Client interface {
	DiscoverSessions(ctx context.Context) ([]DiscoveredSession, error)
	ServerStatus(ctx context.Context, sessionName string) (CoreInfo, error)
	ListTerminals(ctx context.Context, sessionName string) ([]RawTerminal, error)
	GetTerminal(ctx context.Context, sessionName, address string) (RawTerminal, error)
	ReadScrollback(ctx context.Context, sessionName, address string, lines int) ([]string, error)
	SendInput(ctx context.Context, sessionName, address string, data []byte) error
	ResizeTerminal(ctx context.Context, sessionName, address string, cols, rows int) error
}

// BackgroundTerminalCreator is optionally implemented by herdr-core clients supporting 'hc run --bg --outlive-parent --no-parent'.
type BackgroundTerminalCreator interface {
	CreateTerminal(ctx context.Context, sessionName, cwd, name string, command []string) (RawTerminal, error)
}

// SessionLifecycleClient is optionally implemented by herdr-core clients supporting
// stepup-verified 'hc server start --json' and non-default 'hc server stop --json'.
type SessionLifecycleClient interface {
	StartSession(ctx context.Context, sessionName string) error
	StopSession(ctx context.Context, sessionName string) error
}

// ComputeCorePaneGeneration derives a deterministic 64-bit generation token (>= 1, int64-positive)
// for a herdr-core terminal per uds-operations-and-osc7501.md §5.3.
func ComputeCorePaneGeneration(coreID, address string, createdMs, programStartedMs int64) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte("core"))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(coreID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(address))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(strconv.FormatInt(createdMs, 10)))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(strconv.FormatInt(programStartedMs, 10)))
	return (h.Sum64() & 0x7fffffffffffffff) | 1
}

// ComputePaneGeneration is an alias for ComputeCorePaneGeneration.
func ComputePaneGeneration(coreID, address string, createdMs, programStartedMs int64) uint64 {
	return ComputeCorePaneGeneration(coreID, address, createdMs, programStartedMs)
}

// ExecClient invokes the local hc executable (or AIRLOCK_HC_BIN override) non-invasively with scrubbed child env.
type ExecClient struct {
	Getenv   func(string) string
	Environ  func() []string
	LookPath func(string) (string, error)
	Timeout  time.Duration
}

// NewExecClient creates a non-starting CLI adapter for herdr-core (hc 0.1.23+).
func NewExecClient(getenv func(string) string, environ func() []string) *ExecClient {
	if getenv == nil {
		getenv = os.Getenv
	}
	if environ == nil {
		environ = os.Environ
	}
	return &ExecClient{
		Getenv:   getenv,
		Environ:  environ,
		LookPath: exec.LookPath,
		Timeout:  3 * time.Second,
	}
}

// DiscoverSessions performs strictly non-starting AF_UNIX session discovery without invoking hc.
func (c *ExecClient) DiscoverSessions(ctx context.Context) ([]DiscoveredSession, error) {
	return DiscoverSessions(ctx, c.Getenv)
}

func (c *ExecClient) resolveBinary() (string, error) {
	bin := ""
	if c.Getenv != nil {
		bin = c.Getenv("AIRLOCK_HC_BIN")
	}
	if bin == "" {
		bin = "hc"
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

func (c *ExecClient) runHC(ctx context.Context, sessionName string, args ...string) ([]byte, error) {
	if !IsValidSessionName(sessionName) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidSessionID, sessionName)
	}
	// Hard safety guard: never permit destructive or server-starting hc invocations.
	if len(args) > 0 {
		switch args[0] {
		case "kill", "rm", "resize":
			return nil, errors.New("forbidden or unsupported hc command blocked by airlock safety guard")
		case "server":
			if len(args) > 1 && args[1] != "status" {
				return nil, errors.New("forbidden invasive hc server command blocked by airlock safety guard")
			}
		}
	}

	bin, err := c.resolveBinary()
	if err != nil {
		return nil, err
	}

	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, bin, args...)
	cmd.Env = config.ScrubHerdrChildEnv(c.Environ(), sessionName)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return stdout.Bytes(), fmt.Errorf("hc %s failed: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

func isDefaultSessionInput(raw string) bool {
	switch strings.TrimSpace(raw) {
	case "default", "core:default", "default.sock", "core:default.sock":
		return true
	default:
		return false
	}
}

func (c *ExecClient) runHCLifecycle(ctx context.Context, sessionName, subcmd string) ([]byte, error) {
	if subcmd != "start" && subcmd != "stop" {
		return nil, errors.New("forbidden invasive hc server lifecycle command blocked by airlock safety guard")
	}
	if subcmd == "stop" && isDefaultSessionInput(sessionName) {
		return nil, ErrDefaultSessionProtected
	}
	if !IsValidSessionName(sessionName) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidSessionID, sessionName)
	}

	bin, err := c.resolveBinary()
	if err != nil {
		return nil, err
	}

	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, bin, "server", subcmd, "--json")
	cmd.Env = config.ScrubHerdrChildEnv(c.Environ(), sessionName)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return stdout.Bytes(), fmt.Errorf("hc server %s --json failed: %w (%s)", subcmd, err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// StartSession starts a validated herdr-core session daemon via 'hc server start --json' with scrubbed child env.
func (c *ExecClient) StartSession(ctx context.Context, sessionName string) error {
	if !IsValidSessionName(sessionName) {
		return fmt.Errorf("%w: %q", ErrInvalidSessionID, sessionName)
	}
	_, err := c.runHCLifecycle(ctx, sessionName, "start")
	return err
}

// StopSession stops a non-default herdr-core session daemon via 'hc server stop --json' with scrubbed child env.
func (c *ExecClient) StopSession(ctx context.Context, sessionName string) error {
	if isDefaultSessionInput(sessionName) {
		return ErrDefaultSessionProtected
	}
	if !IsValidSessionName(sessionName) {
		return fmt.Errorf("%w: %q", ErrInvalidSessionID, sessionName)
	}
	_, err := c.runHCLifecycle(ctx, sessionName, "stop")
	return err
}

// ServerStatus probes the session's AF_UNIX socket in-process first; falls back to
// 'hc server status --json' only when the socket is definitely stopped (absent/refused)
// and AIRLOCK_HC_BIN is set. Safety rejections from SessionSocketPath or ProbeSessionSocket
// fail closed immediately without invoking hc.
func (c *ExecClient) ServerStatus(ctx context.Context, sessionName string) (CoreInfo, error) {
	if !IsValidSessionName(sessionName) {
		return CoreInfo{}, fmt.Errorf("%w: %q", ErrInvalidSessionID, sessionName)
	}
	if stateDir, err := ResolveHerdrCoreStateDir(c.Getenv); err == nil {
		sockPath, sErr := SessionSocketPath(stateDir, sessionName)
		if sErr != nil {
			return CoreInfo{}, ErrUnavailable
		}
		probe := ProbeSessionSocket(ctx, sockPath)
		if probe.Reachable {
			return CoreInfo{
				ID:      probe.CoreID,
				PID:     probe.PID,
				Version: probe.Version,
			}, nil
		}
		if !probe.DefinitelyStopped {
			return CoreInfo{}, ErrUnavailable
		}
	}
	if c.Getenv == nil || c.Getenv("AIRLOCK_HC_BIN") == "" {
		return CoreInfo{}, ErrUnavailable
	}
	out, err := c.runHC(ctx, sessionName, "server", "status", "--json")
	if err != nil {
		return CoreInfo{}, ErrUnavailable
	}
	var resp struct {
		Running bool     `json:"running"`
		Core    CoreInfo `json:"core"`
		PID     int      `json:"pid"`
		Version string   `json:"version"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		return CoreInfo{}, ErrUnavailable
	}
	pid := resp.PID
	if pid == 0 {
		pid = resp.Core.PID
	}
	ver := resp.Version
	if ver == "" {
		ver = resp.Core.Version
	}
	if !resp.Running && (resp.Core.ID == "" || pid <= 0) {
		return CoreInfo{}, ErrUnavailable
	}
	if resp.Core.ID == "" {
		resp.Core.ID = "core_" + sessionName
	}
	return CoreInfo{
		ID:      resp.Core.ID,
		PID:     pid,
		Version: ver,
	}, nil
}

// ListTerminals queries 'hc ls --json' for sessionName and enriches live entries missing full metadata.
func (c *ExecClient) ListTerminals(ctx context.Context, sessionName string) ([]RawTerminal, error) {
	out, err := c.runHC(ctx, sessionName, "ls", "--json")
	if err != nil {
		return nil, ErrUnavailable
	}
	trimmed := bytes.TrimSpace(out)
	var list []RawTerminal
	if bytes.HasPrefix(trimmed, []byte("{")) {
		var wrapped struct {
			Terminals []RawTerminal `json:"terminals"`
		}
		if err := json.Unmarshal(trimmed, &wrapped); err != nil {
			return nil, fmt.Errorf("decode hc ls --json: %w", err)
		}
		if wrapped.Terminals != nil {
			list = wrapped.Terminals
		} else {
			list = []RawTerminal{}
		}
	} else {
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, fmt.Errorf("decode hc ls --json: %w", err)
		}
	}
	for i := range list {
		if (list[i].State == "" || list[i].State == "live") &&
			(list[i].Foreground == nil || list[i].CreatedMs == 0 || list[i].PID == 0) &&
			ValidateLocalAddress(list[i].Address) == nil {
			if detailOut, getErr := c.runHC(ctx, sessionName, "get", list[i].Address, "--json"); getErr == nil {
				var detailed RawTerminal
				if json.Unmarshal(detailOut, &detailed) == nil && detailed.Address != "" {
					list[i] = detailed
				}
			}
		}
	}
	return list, nil
}

// GetTerminal queries 'hc get <address> --json' directly once without calling ServerStatus.
func (c *ExecClient) GetTerminal(ctx context.Context, sessionName, address string) (RawTerminal, error) {
	if !IsValidSessionName(sessionName) {
		return RawTerminal{}, fmt.Errorf("%w: %q", ErrInvalidSessionID, sessionName)
	}
	if err := ValidateLocalAddress(address); err != nil {
		return RawTerminal{}, err
	}
	out, err := c.runHC(ctx, sessionName, "get", address, "--json")
	if err != nil {
		if errors.Is(err, ErrUnavailable) {
			return RawTerminal{}, ErrUnavailable
		}
		return RawTerminal{}, ErrPaneNotFound
	}
	var term RawTerminal
	if err := json.Unmarshal(out, &term); err != nil {
		return RawTerminal{}, fmt.Errorf("decode hc get --json: %w", err)
	}
	return term, nil
}

// ReadScrollback queries 'hc read <address> --lines <N>' for sessionName.
func (c *ExecClient) ReadScrollback(ctx context.Context, sessionName, address string, lines int) ([]string, error) {
	if !IsValidSessionName(sessionName) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidSessionID, sessionName)
	}
	if err := ValidateLocalAddress(address); err != nil {
		return nil, err
	}
	if lines <= 0 {
		lines = 200
	}
	out, err := c.runHC(ctx, sessionName, "read", address, "--lines", strconv.Itoa(lines))
	if err != nil {
		if errors.Is(err, ErrUnavailable) {
			return nil, ErrUnavailable
		}
		return nil, ErrPaneNotFound
	}
	text := strings.TrimSuffix(string(out), "\n")
	if text == "" {
		return []string{}, nil
	}
	rawLines := strings.Split(text, "\n")
	for i := range rawLines {
		rawLines[i] = strings.TrimSuffix(rawLines[i], "\r")
	}
	if len(rawLines) > lines {
		rawLines = rawLines[len(rawLines)-lines:]
	}
	return rawLines, nil
}

// SendInput routes control/navigation/single keys through 'hc keys <addr> <keys...>' and
// newline-submitted text lines through 'hc send --force <addr> <line>' (unblocking blocked dialogs on hc 0.1.23+).
func (c *ExecClient) SendInput(ctx context.Context, sessionName, address string, data []byte) error {
	if !IsValidSessionName(sessionName) {
		return fmt.Errorf("%w: %q", ErrInvalidSessionID, sessionName)
	}
	if err := ValidateLocalAddress(address); err != nil {
		return err
	}
	actions := PlanCoreInputActions(data)
	for _, act := range actions {
		if act.IsLine {
			var args []string
			if strings.HasPrefix(act.Line, "-") {
				args = []string{"send", "--force", "--", address, act.Line}
			} else {
				args = []string{"send", "--force", address, act.Line}
			}
			if _, err := c.runHC(ctx, sessionName, args...); err != nil {
				return err
			}
			continue
		}
		if len(act.Keys) > 0 {
			args := make([]string, 0, 2+len(act.Keys))
			args = append(args, "keys", address)
			args = append(args, act.Keys...)
			if _, err := c.runHC(ctx, sessionName, args...); err != nil {
				return err
			}
		}
	}
	return nil
}

// ResizeTerminal returns ErrTargetIncompatible because hc 0.1.23+ ships no external CLI resize subcommand.
func (c *ExecClient) ResizeTerminal(_ context.Context, sessionName, address string, _, _ int) error {
	if !IsValidSessionName(sessionName) {
		return fmt.Errorf("%w: %q", ErrInvalidSessionID, sessionName)
	}
	if err := ValidateLocalAddress(address); err != nil {
		return err
	}
	return ErrTargetIncompatible
}

// CreateTerminal spawns a detached herdr-core background terminal via 'hc run --json --bg --outlive-parent --no-parent'.
func (c *ExecClient) CreateTerminal(ctx context.Context, sessionName, cwd, name string, command []string) (RawTerminal, error) {
	if _, err := c.ServerStatus(ctx, sessionName); err != nil {
		return RawTerminal{}, ErrUnavailable
	}
	args := []string{"run", "--json", "--bg", "--outlive-parent", "--no-parent", "--cwd", cwd}
	if name != "" {
		args = append(args, "--name", name)
	}
	if len(command) > 0 {
		args = append(args, "--")
		args = append(args, command...)
	}
	out, err := c.runHC(ctx, sessionName, args...)
	if err != nil {
		return RawTerminal{}, err
	}
	var direct RawTerminal
	if err := json.Unmarshal(out, &direct); err == nil && direct.Address != "" {
		if direct.CreatedMs != 0 {
			return direct, nil
		}
		return c.GetTerminal(ctx, sessionName, direct.Address)
	}
	var wrapped struct {
		Address  string      `json:"address"`
		Terminal RawTerminal `json:"terminal"`
	}
	if err := json.Unmarshal(out, &wrapped); err == nil {
		if wrapped.Terminal.Address != "" {
			if wrapped.Terminal.CreatedMs != 0 {
				return wrapped.Terminal, nil
			}
			return c.GetTerminal(ctx, sessionName, wrapped.Terminal.Address)
		}
		if wrapped.Address != "" {
			return c.GetTerminal(ctx, sessionName, wrapped.Address)
		}
	}
	return RawTerminal{}, errors.New("unable to decode created terminal address from hc run --json")
}
