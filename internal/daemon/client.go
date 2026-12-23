package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"airlock/internal/config"
)

// ErrSocketUnavailable indicates the target UDS socket does not exist or failed lstat/permission checks.
var ErrSocketUnavailable = errors.New("uds socket unavailable")

// GetUDSJSON performs a read-only HTTP GET over a verified 0600 local Unix domain socket and decodes JSON into dst.
// It makes zero filesystem writes and refuses symlinks, non-sockets, or group/world-accessible sockets.
func GetUDSJSON(ctx context.Context, socketPath, requestPath string, timeout time.Duration, maxBytes int64, dst any) (int, error) {
	st, err := os.Lstat(socketPath)
	if err != nil || st.Mode()&os.ModeSymlink != 0 || st.Mode()&os.ModeSocket == 0 || st.Mode().Perm()&0o077 != 0 {
		return 0, ErrSocketUnavailable
	}
	if timeout <= 0 {
		timeout = 1 * time.Second
	}
	if maxBytes <= 0 {
		maxBytes = 64 * 1024
	}

	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(dialCtx, "unix", socketPath)
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost"+requestPath, nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()

	if dst != nil {
		if decErr := json.NewDecoder(io.LimitReader(resp.Body, maxBytes)).Decode(dst); decErr != nil {
			return resp.StatusCode, decErr
		}
	}
	return resp.StatusCode, nil
}

// StripAquariumContextEnv delegates to config.StripAquariumContextEnv for backward compatibility.
func StripAquariumContextEnv(env []string) []string {
	return config.StripAquariumContextEnv(env)
}
