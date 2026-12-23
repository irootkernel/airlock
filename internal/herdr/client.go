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
	"regexp"
	"strconv"
	"strings"
	"time"

	"airlock/internal/daemon"
)

var (
	// ErrUnavailable indicates herdr-core (hc) is not installed or its local server is not running.
	ErrUnavailable = errors.New("herdr-core runtime is unavailable")
	// ErrPaneNotFound indicates the requested pane does not exist or is excluded by Airlock's workspace/agent allowlist.
	ErrPaneNotFound = errors.New("pane not found")
	// ErrInvalidPaneID indicates a syntactically invalid pane identifier.
	ErrInvalidPaneID = errors.New("invalid pane_id")

	paneIDRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)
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

// RawTerminal represents a terminal entry from 'hc ls --json' or 'hc get <addr> --json'.
type RawTerminal struct {
	Address          string            `json:"address"`
	Name             string            `json:"name"`
	State            string            `json:"state"`
	CreatedMs        int64             `json:"created_ms"`
	Cwd              string            `json:"cwd"`
	Argv             []string          `json:"argv,omitempty"`
	PID              int               `json:"pid"`
	ProgramStartedMs int64             `json:"program_started_ms"`
	Turn             int               `json:"turn"`
	Reported         bool              `json:"reported"`
	Status           *RawStatus        `json:"status"`
	Labels           map[string]string `json:"labels,omitempty"`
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

// ValidatePaneID checks that paneID is safe to pass as an hc positional address (never starting with '-').
func ValidatePaneID(paneID string) error {
	if paneID == "" || strings.HasPrefix(paneID, "-") || !paneIDRe.MatchString(paneID) {
		return fmt.Errorf("%w: %q", ErrInvalidPaneID, paneID)
	}
	return nil
}

// ComputePaneGeneration derives a deterministic 64-bit generation token (>= 1, int64-positive)
// over coreID, address, createdMs, and programStartedMs so ID reuse or foreground process restarts
// automatically invalidate prior step-up takeover leases.
func ComputePaneGeneration(coreID, address string, createdMs, programStartedMs int64) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(coreID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(address))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(strconv.FormatInt(createdMs, 10)))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(strconv.FormatInt(programStartedMs, 10)))
	return (h.Sum64() & 0x7fffffffffffffff) | 1
}

// ExecClient invokes the local hc executable (or AIRLOCK_HC_BIN override) non-invasively with AQUARIUM_CONTEXT stripped.
type ExecClient struct {
	Getenv   func(string) string
	Environ  func() []string
	LookPath func(string) (string, error)
	Timeout  time.Duration
}

// NewExecClient creates a non-starting CLI adapter for herdr-core (hc).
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
	// Hard safety guard: never permit lifecycle-mutating hc invocations.
	if len(args) > 0 {
		if args[0] == "kill" || (args[0] == "server" && len(args) > 1 && args[1] != "status") {
			return nil, errors.New("forbidden invasive hc command blocked by airlock safety guard")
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
	cmd.Env = daemon.StripAquariumContextEnv(c.Environ())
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

// ListTerminals queries 'hc ls --json'.
func (c *ExecClient) ListTerminals(ctx context.Context) ([]RawTerminal, error) {
	out, err := c.runHC(ctx, "ls", "--json")
	if err != nil {
		return nil, ErrUnavailable
	}
	var list []RawTerminal
	if err := json.Unmarshal(out, &list); err != nil {
		return nil, fmt.Errorf("decode hc ls --json: %w", err)
	}
	return list, nil
}

// GetTerminal queries 'hc get <address> --json'.
func (c *ExecClient) GetTerminal(ctx context.Context, address string) (RawTerminal, error) {
	if err := ValidatePaneID(address); err != nil {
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
	if err := ValidatePaneID(address); err != nil {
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

// SendInput sends PTY bytes to address via 'hc send <address> <data>'.
func (c *ExecClient) SendInput(ctx context.Context, address string, data []byte) error {
	if err := ValidatePaneID(address); err != nil {
		return err
	}
	_, err := c.runHC(ctx, "send", address, string(data))
	return err
}

// ResizeTerminal resizes address via 'hc resize <address> --cols <C> --rows <R>'.
func (c *ExecClient) ResizeTerminal(ctx context.Context, address string, cols, rows int) error {
	if err := ValidatePaneID(address); err != nil {
		return err
	}
	_, err := c.runHC(ctx, "resize", address, "--cols", strconv.Itoa(cols), "--rows", strconv.Itoa(rows))
	return err
}
