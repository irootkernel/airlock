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
	// ErrUnavailable indicates neither herdr-tui nor herdr-core runtime is reachable.
	ErrUnavailable = errors.New("herdr runtime is unavailable")
	// ErrPaneNotFound indicates the requested pane does not exist in live herdr sessions.
	ErrPaneNotFound = errors.New("pane not found")
	// ErrSessionNotFound indicates the requested session does not exist in live herdr runtimes.
	ErrSessionNotFound = errors.New("session not found")
	// ErrWorkspaceNotFound indicates the requested workspace does not exist in the target session.
	ErrWorkspaceNotFound = errors.New("workspace not found")
	// ErrTargetIncompatible indicates the requested operation or mode is unsupported on the target runtime/pane (422 TARGET_INCOMPATIBLE).
	ErrTargetIncompatible = errors.New("operation is incompatible with target runtime or pane")
	// ErrInvalidPaneID indicates a syntactically invalid pane identifier.
	ErrInvalidPaneID = errors.New("invalid pane_id")
	// ErrInvalidTarget indicates a malformed or mismatched session/workspace/pane creation anchor (400 INVALID_REQUEST).
	ErrInvalidTarget = errors.New("invalid target or working directory")
)

// CoreInfo describes a running local herdr-core session from 'hc server status --json'.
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

// Client abstracts non-starting interactions with herdr-core (hc).
// Implementations must never start, restart, stop, or kill herdr/hc sessions.
type Client interface {
	ServerStatus(ctx context.Context) (CoreInfo, error)
	ListTerminals(ctx context.Context) ([]RawTerminal, error)
	GetTerminal(ctx context.Context, address string) (RawTerminal, error)
	ReadScrollback(ctx context.Context, address string, lines int) ([]string, error)
	SendInput(ctx context.Context, address string, data []byte) error
	ResizeTerminal(ctx context.Context, address string, cols, rows int) error
}

// BackgroundTerminalCreator is optionally implemented by herdr-core clients supporting 'hc run --bg --outlive-parent --no-parent'.
type BackgroundTerminalCreator interface {
	CreateTerminal(ctx context.Context, cwd, name string, command []string) (RawTerminal, error)
}

// SessionNameProvider is optionally implemented by herdr-core clients exposing the active HC_SESSION name.
type SessionNameProvider interface {
	SessionName() string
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

// ComputeTUIPaneGeneration derives a deterministic 64-bit generation token (>= 1, int64-positive)
// for a herdr-tui pane per uds-operations-and-osc7501.md §5.2.
func ComputeTUIPaneGeneration(sessionName, localPaneID, agentSessionKey string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte("tui"))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(sessionName))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(localPaneID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(agentSessionKey))
	return (h.Sum64() & 0x7fffffffffffffff) | 1
}

// ExecClient invokes the local hc executable (or AIRLOCK_HC_BIN override) non-invasively with AQUARIUM_CONTEXT stripped.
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

// SessionName returns the active HC_SESSION name when valid, defaulting to "default".
func (c *ExecClient) SessionName() string {
	if c.Getenv != nil {
		if raw := strings.TrimSpace(c.Getenv("HC_SESSION")); IsValidSimpleSegment(raw) {
			return raw
		}
	}
	return "default"
}

func (c *ExecClient) resolveBinary() (string, error) {
	bin := c.Getenv("AIRLOCK_HC_BIN")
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

func (c *ExecClient) runHC(ctx context.Context, args ...string) ([]byte, error) {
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
	cmd.Env = config.StripAquariumContextEnv(c.Environ())
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return stdout.Bytes(), fmt.Errorf("hc %s failed: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// ServerStatus queries 'hc server status --json' without starting herdr-core.
func (c *ExecClient) ServerStatus(ctx context.Context) (CoreInfo, error) {
	out, err := c.runHC(ctx, "server", "status", "--json")
	if err != nil {
		return CoreInfo{}, ErrUnavailable
	}
	var resp struct {
		Running bool     `json:"running"`
		Core    CoreInfo `json:"core"`
	}
	if err := json.Unmarshal(out, &resp); err != nil || !resp.Running {
		return CoreInfo{}, ErrUnavailable
	}
	if resp.Core.ID == "" {
		resp.Core.ID = "core_default"
	}
	return resp.Core, nil
}

// ListTerminals queries 'hc ls --json' and enriches live entries with 'hc get <addr> --json' when foreground metadata is omitted.
func (c *ExecClient) ListTerminals(ctx context.Context) ([]RawTerminal, error) {
	out, err := c.runHC(ctx, "ls", "--json")
	if err != nil {
		return nil, ErrUnavailable
	}
	var list []RawTerminal
	if err := json.Unmarshal(out, &list); err != nil {
		return nil, fmt.Errorf("decode hc ls --json: %w", err)
	}
	for i := range list {
		if list[i].Foreground == nil && (list[i].State == "" || list[i].State == "live") && ValidateLocalAddress(list[i].Address) == nil {
			if detailOut, getErr := c.runHC(ctx, "get", list[i].Address, "--json"); getErr == nil {
				var detailed RawTerminal
				if json.Unmarshal(detailOut, &detailed) == nil && detailed.Foreground != nil {
					list[i].Foreground = detailed.Foreground
				}
			}
		}
	}
	return list, nil
}

// GetTerminal queries 'hc get <address> --json'.
func (c *ExecClient) GetTerminal(ctx context.Context, address string) (RawTerminal, error) {
	if err := ValidateLocalAddress(address); err != nil {
		return RawTerminal{}, err
	}
	if _, err := c.ServerStatus(ctx); err != nil {
		return RawTerminal{}, ErrUnavailable
	}
	out, err := c.runHC(ctx, "get", address, "--json")
	if err != nil {
		return RawTerminal{}, ErrPaneNotFound
	}
	var term RawTerminal
	if err := json.Unmarshal(out, &term); err != nil {
		return RawTerminal{}, fmt.Errorf("decode hc get --json: %w", err)
	}
	return term, nil
}

// ReadScrollback queries 'hc read <address> --lines <N>'.
func (c *ExecClient) ReadScrollback(ctx context.Context, address string, lines int) ([]string, error) {
	if err := ValidateLocalAddress(address); err != nil {
		return nil, err
	}
	if lines <= 0 {
		lines = 200
	}
	out, err := c.runHC(ctx, "read", address, "--lines", strconv.Itoa(lines))
	if err != nil {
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
func (c *ExecClient) SendInput(ctx context.Context, address string, data []byte) error {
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
			if _, err := c.runHC(ctx, args...); err != nil {
				return err
			}
			continue
		}
		if len(act.Keys) > 0 {
			args := make([]string, 0, 2+len(act.Keys))
			args = append(args, "keys", address)
			args = append(args, act.Keys...)
			if _, err := c.runHC(ctx, args...); err != nil {
				return err
			}
		}
	}
	return nil
}

// ResizeTerminal returns ErrTargetIncompatible because hc 0.1.23+ ships no external CLI resize subcommand.
func (c *ExecClient) ResizeTerminal(_ context.Context, address string, _, _ int) error {
	if err := ValidateLocalAddress(address); err != nil {
		return err
	}
	return ErrTargetIncompatible
}

// CreateTerminal spawns a detached herdr-core background terminal via 'hc run --json --bg --outlive-parent --no-parent'.
func (c *ExecClient) CreateTerminal(ctx context.Context, cwd, name string, command []string) (RawTerminal, error) {
	if _, err := c.ServerStatus(ctx); err != nil {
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
	out, err := c.runHC(ctx, args...)
	if err != nil {
		return RawTerminal{}, err
	}
	var direct RawTerminal
	if err := json.Unmarshal(out, &direct); err == nil && direct.Address != "" {
		if direct.CreatedMs != 0 {
			return direct, nil
		}
		return c.GetTerminal(ctx, direct.Address)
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
			return c.GetTerminal(ctx, wrapped.Terminal.Address)
		}
		if wrapped.Address != "" {
			return c.GetTerminal(ctx, wrapped.Address)
		}
	}
	return RawTerminal{}, errors.New("unable to decode created terminal address from hc run --json")
}
