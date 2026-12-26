package herdr

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"airlock/internal/config"
)

const (
	defaultProbeTimeout = 500 * time.Millisecond
	maxProbeLineBytes   = 64 * 1024
)

// SessionProbeResult describes the outcome of a non-starting AF_UNIX JSON-RPC 2.0 probe against a herdr-core socket.
type SessionProbeResult struct {
	Reachable         bool
	DefinitelyStopped bool
	CoreID            string
	PID               int
	Version           string
	LivePanes         int
	LivePanesKnown    bool
	TotalPanes        int
	SocketPath        string
	Error             string
}

// DiscoveredSession describes a herdr-core session discovered read-only under the local state directory.
type DiscoveredSession struct {
	SessionName    string
	SessionID      string
	State          string
	IsDefault      bool
	Deletable      bool
	CoreID         string
	PID            int
	Version        string
	LivePanes      int
	LivePanesKnown bool
	TotalPanes     int
	SocketPath     string
}

// ResolveHerdrCoreStateDir resolves <XDG_STATE_HOME>/herdr-core when XDG_STATE_HOME is set,
// otherwise <HOME>/.local/state/herdr-core. Non-absolute or NUL-containing paths are rejected.
func ResolveHerdrCoreStateDir(getenv func(string) string) (string, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if xdg := getenv("XDG_STATE_HOME"); xdg != "" {
		if strings.ContainsRune(xdg, 0) || !filepath.IsAbs(xdg) {
			return "", fmt.Errorf("invalid XDG_STATE_HOME %q: must be an absolute path without NUL", xdg)
		}
		return filepath.Join(filepath.Clean(xdg), "herdr-core"), nil
	}
	home := getenv("HOME")
	if home == "" {
		var err error
		home, err = os.UserHomeDir()
		if err != nil || home == "" {
			return "", errors.New("unable to determine HOME directory for herdr-core state dir")
		}
	}
	if strings.ContainsRune(home, 0) || !filepath.IsAbs(home) {
		return "", fmt.Errorf("invalid HOME %q: must be an absolute path without NUL", home)
	}
	return filepath.Join(filepath.Clean(home), ".local", "state", "herdr-core"), nil
}

// SessionSocketPath returns <stateDir>/<sessionName>/<sessionName>.sock validated against the 103-byte macOS sun_path limit.
func SessionSocketPath(stateDir, sessionName string) (string, error) {
	if !IsValidSessionName(sessionName) {
		return "", fmt.Errorf("%w: %q", ErrInvalidSessionID, sessionName)
	}
	if stateDir == "" || strings.ContainsRune(stateDir, 0) || !filepath.IsAbs(stateDir) {
		return "", fmt.Errorf("invalid herdr-core state dir %q", stateDir)
	}
	sockPath := filepath.Join(filepath.Clean(stateDir), sessionName, sessionName+".sock")
	if err := config.ValidateSocketPathBudget(sockPath); err != nil {
		return "", err
	}
	return sockPath, nil
}

// ProbeSessionSocket performs a non-starting AF_UNIX JSON-RPC 2.0 handshake (hello -> server.status)
// after verifying sockPath is a non-symlink Unix socket owned by the current effective UID.
func ProbeSessionSocket(ctx context.Context, sockPath string) SessionProbeResult {
	res := SessionProbeResult{SocketPath: sockPath}
	if sockPath == "" {
		res.Error = "empty socket path"
		return res
	}
	if err := config.ValidateSocketPathBudget(sockPath); err != nil {
		res.Error = err.Error()
		return res
	}

	dirPath := filepath.Dir(sockPath)
	dirSt, dirErr := os.Lstat(dirPath)
	if dirErr != nil {
		res.DefinitelyStopped = errors.Is(dirErr, os.ErrNotExist)
		res.Error = dirErr.Error()
		return res
	}
	if dirSt.Mode()&os.ModeSymlink != 0 || !dirSt.IsDir() {
		res.Error = "session directory is missing, not a directory, or a symlink"
		return res
	}
	dirStatT, ok := dirSt.Sys().(*syscall.Stat_t)
	if !ok {
		res.Error = "unable to inspect session directory ownership"
		return res
	}
	if dirStatT.Uid != uint32(os.Geteuid()) {
		res.Error = "session directory owner UID mismatch"
		return res
	}

	st, err := os.Lstat(sockPath)
	if err != nil {
		res.DefinitelyStopped = errors.Is(err, os.ErrNotExist)
		res.Error = err.Error()
		return res
	}
	if st.Mode()&os.ModeSymlink != 0 {
		res.Error = "socket path is a symlink"
		return res
	}
	if st.Mode()&os.ModeSocket == 0 {
		res.Error = "socket path is not a Unix domain socket"
		return res
	}
	statT, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		res.Error = "unable to inspect socket ownership"
		return res
	}
	if statT.Uid != uint32(os.Geteuid()) {
		res.Error = "socket owner UID mismatch"
		return res
	}

	timeout := defaultProbeTimeout
	probeCtx := ctx
	if probeCtx == nil {
		probeCtx = context.Background()
	}
	var cancel context.CancelFunc
	if deadline, hasDeadline := probeCtx.Deadline(); hasDeadline {
		rem := time.Until(deadline)
		if rem <= 0 {
			res.Error = context.DeadlineExceeded.Error()
			return res
		}
		if rem < timeout {
			timeout = rem
		}
	} else {
		probeCtx, cancel = context.WithTimeout(probeCtx, timeout)
		defer cancel()
	}

	var dialer net.Dialer
	dialer.Timeout = timeout
	conn, err := dialer.DialContext(probeCtx, "unix", sockPath)
	if err != nil {
		res.DefinitelyStopped = errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, os.ErrNotExist)
		res.Error = err.Error()
		return res
	}
	defer func() { _ = conn.Close() }()

	if deadline, hasDeadline := probeCtx.Deadline(); hasDeadline {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}

	reader := bufio.NewReaderSize(conn, 8192)

	helloReq := "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"hello\",\"params\":{\"client\":\"airlock\",\"protocol\":1}}\n"
	if _, err := io.WriteString(conn, helloReq); err != nil {
		res.Error = fmt.Sprintf("write hello: %v", err)
		return res
	}
	helloLine, err := readBoundedJSONLine(reader, maxProbeLineBytes)
	if err != nil {
		res.Error = fmt.Sprintf("read hello: %v", err)
		return res
	}
	var helloResp struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   json.RawMessage `json:"error"`
		Result  *struct {
			Generation json.RawMessage `json:"generation"`
			Version    string          `json:"version"`
		} `json:"result"`
	}
	if err := json.Unmarshal(helloLine, &helloResp); err != nil {
		res.Error = fmt.Sprintf("decode hello: %v", err)
		return res
	}
	if helloResp.JSONRPC != "2.0" {
		res.Error = "hello response missing jsonrpc 2.0"
		return res
	}
	if hasJSONRPCError(helloResp.Error) {
		res.Error = "hello returned JSON-RPC error"
		return res
	}
	if id, ok := parseExactJSONInt(helloResp.ID); !ok || id != 1 {
		res.Error = "hello response id mismatch"
		return res
	}
	if helloResp.Result == nil {
		res.Error = "hello missing result"
		return res
	}
	if _, ok := parseExactJSONInt(helloResp.Result.Generation); !ok {
		res.Error = "hello missing numeric generation"
		return res
	}

	statusReq := "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"server.status\",\"params\":{}}\n"
	if _, err := io.WriteString(conn, statusReq); err != nil {
		res.Error = fmt.Sprintf("write server.status: %v", err)
		return res
	}
	statusLine, err := readBoundedJSONLine(reader, maxProbeLineBytes)
	if err != nil {
		res.Error = fmt.Sprintf("read server.status: %v", err)
		return res
	}
	var statusResp struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   json.RawMessage `json:"error"`
		Result  *struct {
			Core *struct {
				ID      string `json:"id"`
				Version string `json:"version"`
			} `json:"core"`
			PID      int    `json:"pid"`
			Version  string `json:"version"`
			Live     *int   `json:"live"`
			Finished *int   `json:"finished"`
		} `json:"result"`
	}
	if err := json.Unmarshal(statusLine, &statusResp); err != nil {
		res.Error = fmt.Sprintf("decode server.status: %v", err)
		return res
	}
	if statusResp.JSONRPC != "2.0" {
		res.Error = "server.status response missing jsonrpc 2.0"
		return res
	}
	if hasJSONRPCError(statusResp.Error) {
		res.Error = "server.status returned JSON-RPC error"
		return res
	}
	if id, ok := parseExactJSONInt(statusResp.ID); !ok || id != 2 {
		res.Error = "server.status response id mismatch"
		return res
	}
	if statusResp.Result == nil || statusResp.Result.Core == nil || statusResp.Result.Core.ID == "" || statusResp.Result.PID <= 0 {
		res.Error = "server.status missing core.id or pid"
		return res
	}

	ver := statusResp.Result.Version
	if ver == "" {
		ver = statusResp.Result.Core.Version
	}
	if ver == "" {
		ver = helloResp.Result.Version
	}

	live := 0
	liveKnown := false
	if statusResp.Result.Live != nil && *statusResp.Result.Live >= 0 {
		live = *statusResp.Result.Live
		liveKnown = true
	}
	finished := 0
	if statusResp.Result.Finished != nil && *statusResp.Result.Finished >= 0 {
		finished = *statusResp.Result.Finished
	}

	res.Reachable = true
	res.CoreID = statusResp.Result.Core.ID
	res.PID = statusResp.Result.PID
	res.Version = ver
	res.LivePanes = live
	res.LivePanesKnown = liveKnown
	res.TotalPanes = live + finished
	return res
}

// DiscoverSessions enumerates regular non-symlink session directories under the herdr-core state dir,
// always synthesizes "default", probes each socket non-invasively, and returns sessions sorted with "default" first.
func DiscoverSessions(ctx context.Context, getenv func(string) string) ([]DiscoveredSession, error) {
	stateDir, err := ResolveHerdrCoreStateDir(getenv)
	if err != nil {
		return nil, err
	}

	seen := map[string]struct{}{"default": {}}
	rejected := map[string]bool{}
	entries, readErr := os.ReadDir(stateDir)
	if readErr != nil {
		if !errors.Is(readErr, os.ErrNotExist) {
			return nil, fmt.Errorf("read herdr-core state dir: %w", readErr)
		}
	} else {
		for _, entry := range entries {
			name := entry.Name()
			if !IsValidSessionName(name) {
				continue
			}
			st, lErr := os.Lstat(filepath.Join(stateDir, name))
			if lErr != nil || st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
				if name == "default" {
					rejected[name] = true
				}
				continue
			}
			if statT, ok := st.Sys().(*syscall.Stat_t); !ok || statT.Uid != uint32(os.Geteuid()) {
				if name == "default" {
					rejected[name] = true
				}
				continue
			}
			seen[name] = struct{}{}
		}
	}

	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		if names[i] == "default" {
			return true
		}
		if names[j] == "default" {
			return false
		}
		return names[i] < names[j]
	})

	out := make([]DiscoveredSession, 0, len(names))
	for _, name := range names {
		ds := DiscoveredSession{
			SessionName: name,
			SessionID:   FormatSessionID(RuntimeCore, name),
			State:       "stopped",
			IsDefault:   name == "default",
			Deletable:   name != "default",
		}
		if rejected[name] {
			out = append(out, ds)
			continue
		}
		sockPath, sErr := SessionSocketPath(stateDir, name)
		if sErr == nil {
			ds.SocketPath = sockPath
			probeCtx, probeCancel := context.WithTimeout(ctx, defaultProbeTimeout)
			probe := ProbeSessionSocket(probeCtx, sockPath)
			probeCancel()
			if probe.Reachable {
				ds.State = "running"
				ds.CoreID = probe.CoreID
				ds.PID = probe.PID
				ds.Version = probe.Version
				ds.LivePanes = probe.LivePanes
				ds.LivePanesKnown = probe.LivePanesKnown
				ds.TotalPanes = probe.TotalPanes
			}
		}
		out = append(out, ds)
	}
	return out, nil
}

func readBoundedJSONLine(r *bufio.Reader, maxBytes int) ([]byte, error) {
	var buf []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(buf)+len(frag) > maxBytes {
			return nil, errors.New("JSON-RPC response line exceeds 64 KiB limit")
		}
		buf = append(buf, frag...)
		if err == nil {
			return bytes.TrimSpace(buf), nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
	}
}

func hasJSONRPCError(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}

func parseExactJSONInt(raw json.RawMessage) (int64, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return 0, false
	}
	if (trimmed[0] < '0' || trimmed[0] > '9') && trimmed[0] != '-' {
		return 0, false
	}
	v, err := strconv.ParseInt(string(trimmed), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}
