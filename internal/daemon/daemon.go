package daemon

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"airlock/internal/config"
	"airlock/internal/security"
)

// darwinXucredVersion matches macOS <sys/ucred.h> XUCRED_VERSION (0).
const darwinXucredVersion uint32 = 0

var (
	// ErrAlreadyRunning indicates another active daemon holds <AIRLOCK_HOME>/run/airlock.lock.
	ErrAlreadyRunning = errors.New("airlock daemon is already running")
	uuidRe            = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
)

// LockMetadata stores the JSON payload persisted inside <AIRLOCK_HOME>/run/airlock.lock while locked.
type LockMetadata struct {
	PID        int    `json:"pid"`
	InstanceID string `json:"instance_id"`
	StartedAt  string `json:"started_at"`
}

// StatusReport represents the read-only state reported by airlock daemon status.
type StatusReport struct {
	ServiceState string  `json:"service_state"`
	SocketPath   string  `json:"socket_path"`
	PID          *int    `json:"pid"`
	InstanceID   *string `json:"instance_id"`
}

// HandlerBuilder constructs the HTTP handler served over <AIRLOCK_HOME>/run/airlock.sock.
type HandlerBuilder func(paths config.Paths, instanceID string, stepupKey []byte, cfg config.Config) (http.Handler, io.Closer, error)

// StripAquariumContextEnv returns a copy of env with any AQUARIUM_CONTEXT entry removed (Gul D13).
func StripAquariumContextEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		if entry == "AQUARIUM_CONTEXT" || strings.HasPrefix(entry, "AQUARIUM_CONTEXT=") {
			continue
		}
		out = append(out, entry)
	}
	return out
}

// EnsureInstanceID loads or atomically creates <AIRLOCK_HOME>/instance_id (0600, stable UUIDv4).
func EnsureInstanceID(paths config.Paths) (string, error) {
	if err := config.EnsurePrivateDir(paths.Home); err != nil {
		return "", err
	}
	st, err := os.Lstat(paths.InstanceIDFile)
	if err == nil {
		if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 {
			return "", fmt.Errorf("%w: unsafe instance_id file %s", config.ErrUnsafeStatePath, paths.InstanceIDFile)
		}
		f, openErr := os.OpenFile(paths.InstanceIDFile, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if openErr != nil {
			return "", openErr
		}
		raw, readErr := io.ReadAll(io.LimitReader(f, 128))
		_ = f.Close()
		if readErr != nil {
			return "", readErr
		}
		id := strings.TrimSpace(string(raw))
		if !uuidRe.MatchString(id) {
			return "", fmt.Errorf("%w: malformed UUID in %s", config.ErrUnsafeStatePath, paths.InstanceIDFile)
		}
		return id, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}

	id, genErr := newUUIDv4()
	if genErr != nil {
		return "", genErr
	}
	f, err := os.CreateTemp(paths.Home, ".instance_id.*")
	if err != nil {
		return "", err
	}
	tmpPath := f.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return "", err
	}
	if _, err := f.WriteString(id + "\n"); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	if err := os.Link(tmpPath, paths.InstanceIDFile); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	return EnsureInstanceID(paths)
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf(
		"%s-%s-%s-%s-%s",
		hex.EncodeToString(b[0:4]),
		hex.EncodeToString(b[4:6]),
		hex.EncodeToString(b[6:8]),
		hex.EncodeToString(b[8:10]),
		hex.EncodeToString(b[10:16]),
	), nil
}

// InspectLockReadOnly checks whether an active process holds flock(LOCK_EX) on lockPath without creating or modifying files.
func InspectLockReadOnly(lockPath string) (bool, LockMetadata, error) {
	st, err := os.Lstat(lockPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, LockMetadata{}, nil
		}
		return false, LockMetadata{}, err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 {
		return false, LockMetadata{}, fmt.Errorf("%w: unsafe lock file %s", config.ErrUnsafeStatePath, lockPath)
	}
	if sysStat, ok := st.Sys().(*syscall.Stat_t); ok && sysStat.Uid != uint32(os.Geteuid()) {
		return false, LockMetadata{}, fmt.Errorf("%w: lock file %s owned by foreign uid %d", config.ErrUnsafeStatePath, lockPath, sysStat.Uid)
	}

	f, err := os.OpenFile(lockPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, LockMetadata{}, nil
		}
		return false, LockMetadata{}, err
	}
	defer func() { _ = f.Close() }()

	flockErr := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if flockErr == nil {
		_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
		return false, LockMetadata{}, nil
	}
	if !errors.Is(flockErr, unix.EWOULDBLOCK) && !errors.Is(flockErr, unix.EAGAIN) {
		return false, LockMetadata{}, flockErr
	}

	raw, readErr := io.ReadAll(io.LimitReader(f, 4096))
	if readErr != nil {
		return true, LockMetadata{}, nil
	}
	var meta LockMetadata
	if len(strings.TrimSpace(string(raw))) > 0 {
		_ = json.Unmarshal(raw, &meta)
	}
	return true, meta, nil
}

// Status performs a read-only daemon status check without mutating the filesystem.
func Status(paths config.Paths) (StatusReport, error) {
	if err := config.ValidateSocketPathBudget(paths.SocketPath); err != nil {
		return StatusReport{}, err
	}
	if err := config.InspectStateRootReadOnly(paths); err != nil {
		return StatusReport{}, err
	}

	rep := StatusReport{
		ServiceState: "stopped",
		SocketPath:   paths.SocketPath,
	}

	locked, meta, err := InspectLockReadOnly(paths.LockPath)
	if err != nil {
		return StatusReport{}, err
	}

	descOK, descInstance := ProbeDescribeUDS(paths.SocketPath, 500*time.Millisecond)
	if descOK {
		rep.ServiceState = "running"
		if locked && meta.PID > 0 {
			pid := meta.PID
			rep.PID = &pid
		}
		if descInstance != "" {
			id := descInstance
			rep.InstanceID = &id
		} else if locked && meta.InstanceID != "" {
			id := meta.InstanceID
			rep.InstanceID = &id
		}
	}
	return rep, nil
}

// ProbeDescribeUDS checks GET http://localhost/aquarium/v1/describe over socketPath when it exists as a safe UDS.
func ProbeDescribeUDS(socketPath string, timeout time.Duration) (bool, string) {
	st, err := os.Lstat(socketPath)
	if err != nil || st.Mode()&os.ModeSymlink != 0 || st.Mode()&os.ModeSocket == 0 || st.Mode().Perm()&0o077 != 0 {
		return false, ""
	}
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath)
		},
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
	}
	req, err := http.NewRequest(http.MethodGet, "http://localhost/aquarium/v1/describe", nil)
	if err != nil {
		return false, ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, ""
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return false, ""
	}
	var desc struct {
		Schema     string `json:"schema"`
		Tool       string `json:"tool"`
		InstanceID string `json:"instance_id"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16*1024)).Decode(&desc); err != nil {
		return false, ""
	}
	if desc.Schema == "aquarium.describe/v1" && desc.Tool == "airlock" {
		return true, desc.InstanceID
	}
	return false, ""
}

// VerifyPeerUID inspects macOS LOCAL_PEERCRED on uconn and reports whether the peer UID matches expectedUID.
func VerifyPeerUID(uconn *net.UnixConn, expectedUID uint32) bool {
	rawConn, err := uconn.SyscallConn()
	if err != nil {
		return false
	}
	allowed := false
	ctrlErr := rawConn.Control(func(fd uintptr) {
		cred, credErr := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if credErr != nil {
			return
		}
		if cred.Version == darwinXucredVersion && cred.Uid == expectedUID {
			allowed = true
		}
	})
	return ctrlErr == nil && allowed
}

type peerUIDConnListener struct {
	net.Listener
	expectedUID uint32
}

func (l *peerUIDConnListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		uconn, ok := conn.(*net.UnixConn)
		if !ok {
			_ = conn.Close()
			continue
		}
		if !VerifyPeerUID(uconn, l.expectedUID) {
			_ = uconn.Close()
			continue
		}
		return uconn, nil
	}
}

// RunForeground runs the Airlock UDS daemon in the foreground until ctx is canceled or SIGINT/SIGTERM arrives.
func RunForeground(ctx context.Context, paths config.Paths, toolVersion string, buildHandler HandlerBuilder) error {
	// Strip inherited AQUARIUM_CONTEXT unconditionally (Gul D13).
	_ = os.Unsetenv("AQUARIUM_CONTEXT")

	if err := config.ValidateSocketPathBudget(paths.SocketPath); err != nil {
		return err
	}
	if err := config.EnsurePrivateDir(paths.Home); err != nil {
		return err
	}
	if err := config.EnsurePrivateDir(paths.RunDir); err != nil {
		return err
	}
	if err := config.EnsurePrivateDir(paths.LogsDir); err != nil {
		return err
	}
	if err := config.InspectStateRootReadOnly(paths); err != nil {
		return err
	}

	cfg, _, err := config.LoadEffective(paths)
	if err != nil {
		return err
	}

	lockFile, err := acquireLockFile(paths.LockPath)
	if err != nil {
		return err
	}
	defer func() {
		_ = unix.Flock(int(lockFile.Fd()), unix.LOCK_UN)
		_ = lockFile.Close()
	}()

	instanceID, err := EnsureInstanceID(paths)
	if err != nil {
		return err
	}
	stepupKey, err := security.EnsureStepupKey(paths.StepupKeyPath)
	if err != nil {
		return err
	}

	meta := LockMetadata{
		PID:        os.Getpid(),
		InstanceID: instanceID,
		StartedAt:  time.Now().UTC().Format(time.RFC3339),
	}
	metaBytes, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	if err := lockFile.Truncate(0); err != nil {
		return err
	}
	if _, err := lockFile.Seek(0, 0); err != nil {
		return err
	}
	if _, err := lockFile.Write(append(metaBytes, '\n')); err != nil {
		return err
	}
	if err := lockFile.Sync(); err != nil {
		return err
	}

	// Safe to unlink stale airlock.sock only AFTER holding airlock.lock exclusively.
	if st, statErr := os.Lstat(paths.SocketPath); statErr == nil {
		if st.Mode()&os.ModeSymlink != 0 || st.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("%w: refusing to unlink non-socket at %s", config.ErrUnsafeStatePath, paths.SocketPath)
		}
		if rmErr := os.Remove(paths.SocketPath); rmErr != nil {
			return fmt.Errorf("remove stale socket %s: %w", paths.SocketPath, rmErr)
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return statErr
	}

	var handler http.Handler
	var handlerCloser io.Closer
	if buildHandler != nil {
		handler, handlerCloser, err = buildHandler(paths, instanceID, stepupKey, cfg)
		if err != nil {
			return err
		}
	} else {
		handler = minimalDescribeHandler(toolVersion, instanceID)
	}
	if handlerCloser != nil {
		defer func() { _ = handlerCloser.Close() }()
	}

	rawLn, err := net.Listen("unix", paths.SocketPath)
	if err != nil {
		return fmt.Errorf("listen unix %s: %w", paths.SocketPath, err)
	}
	if err := os.Chmod(paths.SocketPath, 0o600); err != nil {
		_ = rawLn.Close()
		_ = os.Remove(paths.SocketPath)
		return fmt.Errorf("chmod 0600 %s: %w", paths.SocketPath, err)
	}
	sockSt, err := os.Lstat(paths.SocketPath)
	if err != nil || sockSt.Mode()&os.ModeSymlink != 0 || sockSt.Mode()&os.ModeSocket == 0 || sockSt.Mode().Perm() != 0o600 {
		_ = rawLn.Close()
		_ = os.Remove(paths.SocketPath)
		return fmt.Errorf("%w: socket %s failed post-bind 0600 verification", config.ErrUnsafeStatePath, paths.SocketPath)
	}
	defer func() { _ = os.Remove(paths.SocketPath) }()

	ln := &peerUIDConnListener{
		Listener:    rawLn,
		expectedUID: uint32(os.Geteuid()),
	}

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	sigCtx, stopSignals := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()

	serveErrCh := make(chan error, 1)
	go func() {
		err := srv.Serve(ln)
		if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
			serveErrCh <- nil
			return
		}
		serveErrCh <- err
	}()

	select {
	case serveErr := <-serveErrCh:
		return serveErr
	case <-sigCtx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		_ = ln.Close()
		return <-serveErrCh
	}
}

func acquireLockFile(lockPath string) (*os.File, error) {
	if st, err := os.Lstat(lockPath); err == nil {
		if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("%w: unsafe lock file %s", config.ErrUnsafeStatePath, lockPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file %s: %w", lockPath, err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil, ErrAlreadyRunning
		}
		return nil, fmt.Errorf("flock %s: %w", lockPath, err)
	}
	return f, nil
}

func minimalDescribeHandler(toolVersion, instanceID string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/aquarium/v1/describe", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(
			w,
			`{"schema":"aquarium.describe/v1","tool":"airlock","tool_version":"v%s","instance_id":%q,"peer_check":"uid","api":[{"base":"/api/v1","contract":"json-schema-2020-12","digest":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a","envelope":"airlock.envelope/v1"}],"manifest":"/aquarium/v1/operations","events":[{"mode":"ndjson","scope":"resource","operation":"pane.watch"}],"required_headers":[],"capabilities":["terminal-bridge","osc-7501","context-refs"],"content_origins":[]}`+"\n",
			toolVersion,
			instanceID,
		)
	})
	return mux
}

// StartBackground launches a detached airlock daemon run subprocess if not already running and polls UDS readiness up to 3s.
func StartBackground(paths config.Paths, selfExecutable string, baseEnv []string) (StatusReport, bool, error) {
	if err := config.ValidateSocketPathBudget(paths.SocketPath); err != nil {
		return StatusReport{}, false, err
	}
	if err := config.InspectStateRootReadOnly(paths); err != nil {
		return StatusReport{}, false, err
	}

	cur, err := Status(paths)
	if err != nil {
		return StatusReport{}, false, err
	}
	if cur.ServiceState == "running" {
		return cur, true, nil
	}

	if selfExecutable == "" {
		selfExecutable, err = os.Executable()
		if err != nil {
			return StatusReport{}, false, fmt.Errorf("resolve airlock executable: %w", err)
		}
	}

	if err := config.EnsurePrivateDir(paths.Home); err != nil {
		return StatusReport{}, false, err
	}
	if err := config.EnsurePrivateDir(paths.RunDir); err != nil {
		return StatusReport{}, false, err
	}
	if err := config.EnsurePrivateDir(paths.LogsDir); err != nil {
		return StatusReport{}, false, err
	}

	if st, statErr := os.Lstat(paths.DaemonLogPath); statErr == nil {
		if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 {
			return StatusReport{}, false, fmt.Errorf("%w: unsafe daemon.log %s", config.ErrUnsafeStatePath, paths.DaemonLogPath)
		}
	}
	logFile, err := os.OpenFile(paths.DaemonLogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return StatusReport{}, false, fmt.Errorf("open daemon.log: %w", err)
	}
	_ = logFile.Chmod(0o600)

	if len(baseEnv) == 0 {
		baseEnv = os.Environ()
	}
	cleanEnv := StripAquariumContextEnv(baseEnv)
	hasHomeOverride := false
	for _, kv := range cleanEnv {
		if strings.HasPrefix(kv, "AIRLOCK_HOME=") {
			hasHomeOverride = true
			break
		}
	}
	if !hasHomeOverride {
		cleanEnv = append(cleanEnv, "AIRLOCK_HOME="+paths.Home)
	}

	cmd := exec.Command(selfExecutable, "daemon", "run")
	cmd.Env = cleanEnv
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	startErr := cmd.Start()
	_ = logFile.Close()
	if startErr != nil {
		return StatusReport{}, false, fmt.Errorf("spawn daemon run: %w", startErr)
	}

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		rep, stErr := Status(paths)
		if stErr == nil && rep.ServiceState == "running" {
			return rep, false, nil
		}
		select {
		case exitErr := <-waitDone:
			if rep2, err2 := Status(paths); err2 == nil && rep2.ServiceState == "running" {
				return rep2, true, nil
			}
			return StatusReport{}, false, fmt.Errorf("daemon exited before becoming ready: %v", exitErr)
		case <-time.After(25 * time.Millisecond):
		}
	}
	return StatusReport{}, false, errors.New("timed out waiting for airlock daemon UDS readiness")
}

// Stop sends SIGTERM to the lock-verified same-UID airlock daemon PID (if running) and waits for clean shutdown.
func Stop(paths config.Paths) (bool, error) {
	if err := config.ValidateSocketPathBudget(paths.SocketPath); err != nil {
		return false, err
	}
	if err := config.InspectStateRootReadOnly(paths); err != nil {
		return false, err
	}

	locked, meta, err := InspectLockReadOnly(paths.LockPath)
	if err != nil {
		return false, err
	}
	if !locked {
		if st, statErr := os.Lstat(paths.SocketPath); statErr == nil && st.Mode()&os.ModeSymlink == 0 && st.Mode()&os.ModeSocket != 0 {
			_ = os.Remove(paths.SocketPath)
		}
		return false, nil
	}

	if meta.PID <= 1 || meta.PID == os.Getpid() {
		return false, fmt.Errorf("refusing to signal invalid daemon pid %d in %s", meta.PID, paths.LockPath)
	}
	if err := syscall.Kill(meta.PID, 0); err != nil {
		if errors.Is(err, syscall.ESRCH) {
			return false, nil
		}
		return false, fmt.Errorf("verify daemon pid %d ownership: %w", meta.PID, err)
	}
	if err := syscall.Kill(meta.PID, syscall.SIGTERM); err != nil && !errors.Is(err, syscall.ESRCH) {
		return false, fmt.Errorf("send SIGTERM to airlock daemon pid %d: %w", meta.PID, err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		stillLocked, _, lockErr := InspectLockReadOnly(paths.LockPath)
		if lockErr == nil && !stillLocked {
			if st, statErr := os.Lstat(paths.SocketPath); statErr == nil && st.Mode()&os.ModeSymlink == 0 && st.Mode()&os.ModeSocket != 0 {
				_ = os.Remove(paths.SocketPath)
			}
			return true, nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	return false, fmt.Errorf("timed out waiting for airlock daemon pid %d to release lock", meta.PID)
}
