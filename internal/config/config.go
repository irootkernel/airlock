package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

// MaxSocketPathBytes is the maximum UTF-8 byte length for a macOS sockaddr_un.sun_path socket path (104 bytes including trailing NUL).
const MaxSocketPathBytes = 103

const (
	DefaultScrollbackLines       = 500
	MinScrollbackLines           = 64
	MaxScrollbackLines           = 10000
	DefaultRemoteTerminalEnabled = false
	DefaultAuditRetentionDays    = 14
	MinAuditRetentionDays        = 1
	MaxAuditRetentionDays        = 365
)

var (
	// ErrConfigAlreadyExists indicates airlock config init refused to overwrite an existing config.yaml.
	ErrConfigAlreadyExists = errors.New("config.yaml already exists; use 'airlock config reset --yes' to overwrite")
	// ErrSocketPathTooLong indicates the resolved UDS socket path exceeds macOS's 103-byte sun_path limit.
	ErrSocketPathTooLong = errors.New("socket path exceeds 103-byte macOS sun_path limit")
	// ErrUnsafeStatePath indicates a symlink, unexpected file type, or group/world permission on AIRLOCK_HOME.
	ErrUnsafeStatePath = errors.New("unsafe state path or permissions")
	// ErrInvalidConfig indicates a malformed flat YAML line or out-of-range configuration value.
	ErrInvalidConfig = errors.New("invalid configuration")
)

var (
	flatLineRe = regexp.MustCompile(`^([A-Za-z0-9_.-]+):[ \t]+([^ \t\r\n][^\r\n]*?)[ \t]*$`)
	digitsRe   = regexp.MustCompile(`^[0-9]+$`)
)

// Paths holds all resolved filesystem locations under <AIRLOCK_HOME>.
type Paths struct {
	Home           string
	RunDir         string
	LogsDir        string
	ConfigFile     string
	InstanceIDFile string
	SocketPath     string
	LockPath       string
	StepupKeyPath  string
	AuditLogPath   string
	DaemonLogPath  string
}

// Config holds effective Airlock daemon configuration values.
type Config struct {
	ScrollbackLines       int      `json:"scrollback_lines"`
	RemoteTerminalEnabled bool     `json:"remote_terminal_enabled"`
	WorkspaceRoots        []string `json:"workspace_roots"`
	AuditRetentionDays    int      `json:"audit_retention_days"`
}

// RepoConfig represents the optional repository-root /config.yaml test isolation helper.
type RepoConfig struct {
	Schema       string
	IsolationDir string
}

// DefaultConfig returns built-in default configuration values.
func DefaultConfig() Config {
	return Config{
		ScrollbackLines:       DefaultScrollbackLines,
		RemoteTerminalEnabled: DefaultRemoteTerminalEnabled,
		WorkspaceRoots:        []string{},
		AuditRetentionDays:    DefaultAuditRetentionDays,
	}
}

// ResolvePaths determines <AIRLOCK_HOME> and derived runtime file paths without touching the filesystem.
func ResolvePaths(getenv func(string) string) (Paths, error) {
	if getenv == nil {
		getenv = os.Getenv
	}

	var home string
	if v := getenv("AIRLOCK_HOME"); v != "" {
		home = v
	} else if rk := getenv("ROOT_KERNEL_HOME"); rk != "" {
		trimmed, err := cleanStrictAbsPath(rk)
		if err != nil {
			return Paths{}, fmt.Errorf("invalid ROOT_KERNEL_HOME: %w", err)
		}
		home = trimmed + "/airlock"
	} else {
		userHome := getenv("HOME")
		if userHome == "" {
			var err error
			userHome, err = os.UserHomeDir()
			if err != nil || userHome == "" {
				return Paths{}, fmt.Errorf("%w: unable to determine HOME directory", ErrUnsafeStatePath)
			}
		}
		trimmed, err := cleanStrictAbsPath(userHome)
		if err != nil {
			return Paths{}, fmt.Errorf("invalid HOME: %w", err)
		}
		home = trimmed + "/.root-kernel/airlock"
	}

	cleanedHome, err := cleanStrictAbsPath(home)
	if err != nil {
		return Paths{}, fmt.Errorf("invalid AIRLOCK_HOME: %w", err)
	}
	if cleanedHome == "/" {
		return Paths{}, fmt.Errorf("%w: AIRLOCK_HOME cannot be '/'", ErrUnsafeStatePath)
	}

	runDir := cleanedHome + "/run"
	logsDir := cleanedHome + "/logs"
	return Paths{
		Home:           cleanedHome,
		RunDir:         runDir,
		LogsDir:        logsDir,
		ConfigFile:     cleanedHome + "/config.yaml",
		InstanceIDFile: cleanedHome + "/instance_id",
		SocketPath:     runDir + "/airlock.sock",
		LockPath:       runDir + "/airlock.lock",
		StepupKeyPath:  runDir + "/stepup.key",
		AuditLogPath:   logsDir + "/takeover-audit.jsonl",
		DaemonLogPath:  logsDir + "/daemon.log",
	}, nil
}

func cleanStrictAbsPath(raw string) (string, error) {
	if !strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("%w: path %q must be absolute", ErrUnsafeStatePath, raw)
	}
	if strings.ContainsRune(raw, 0) {
		return "", fmt.Errorf("%w: path contains NUL byte", ErrUnsafeStatePath)
	}
	trimmed := raw
	for len(trimmed) > 1 && strings.HasSuffix(trimmed, "/") {
		trimmed = strings.TrimSuffix(trimmed, "/")
	}
	parts := strings.Split(trimmed, "/")
	for i, seg := range parts {
		if i == 0 {
			continue
		}
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("%w: path %q contains non-canonical segment %q", ErrUnsafeStatePath, raw, seg)
		}
	}
	return trimmed, nil
}

// ValidateSocketPathBudget verifies that socketPath fits macOS's 103-byte sun_path budget.
func ValidateSocketPathBudget(socketPath string) error {
	if len(socketPath) > MaxSocketPathBytes {
		return fmt.Errorf("%w: %q is %d bytes (max %d)", ErrSocketPathTooLong, socketPath, len(socketPath), MaxSocketPathBytes)
	}
	return nil
}

// InspectStateRootReadOnly checks existing directories and files under paths using os.Lstat without creating or modifying anything.
func InspectStateRootReadOnly(paths Paths) error {
	homeInfo, err := os.Lstat(paths.Home)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("%w: lstat %s: %v", ErrUnsafeStatePath, paths.Home, err)
	}
	if err := checkDirInfo(paths.Home, homeInfo); err != nil {
		return err
	}

	for _, dirPath := range []string{paths.RunDir, paths.LogsDir} {
		st, err := os.Lstat(dirPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return fmt.Errorf("%w: lstat %s: %v", ErrUnsafeStatePath, dirPath, err)
		}
		if err := checkDirInfo(dirPath, st); err != nil {
			return err
		}
	}

	regularFiles := []struct {
		path      string
		exactSize int64
	}{
		{paths.ConfigFile, -1},
		{paths.InstanceIDFile, -1},
		{paths.LockPath, -1},
		{paths.StepupKeyPath, 32},
		{paths.AuditLogPath, -1},
		{paths.DaemonLogPath, -1},
	}
	for _, item := range regularFiles {
		st, err := os.Lstat(item.path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return fmt.Errorf("%w: lstat %s: %v", ErrUnsafeStatePath, item.path, err)
		}
		if err := checkFileInfo(item.path, st, item.exactSize); err != nil {
			return err
		}
	}

	if sockInfo, err := os.Lstat(paths.SocketPath); err == nil {
		if sockInfo.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s is a symlink", ErrUnsafeStatePath, paths.SocketPath)
		}
		if sockInfo.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("%w: %s is not a Unix domain socket", ErrUnsafeStatePath, paths.SocketPath)
		}
		if sockInfo.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("%w: %s has group/world permissions (%04o)", ErrUnsafeStatePath, paths.SocketPath, sockInfo.Mode().Perm())
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: lstat %s: %v", ErrUnsafeStatePath, paths.SocketPath, err)
	}

	if _, _, err := LoadEffective(paths); err != nil {
		return err
	}
	return nil
}

func checkDirInfo(path string, st os.FileInfo) error {
	if st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s is a symlink", ErrUnsafeStatePath, path)
	}
	if !st.Mode().IsDir() {
		return fmt.Errorf("%w: %s is not a directory", ErrUnsafeStatePath, path)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: %s has group/world permissions (%04o); expected 0700", ErrUnsafeStatePath, path, st.Mode().Perm())
	}
	return nil
}

func checkFileInfo(path string, st os.FileInfo, exactSize int64) error {
	if st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s is a symlink", ErrUnsafeStatePath, path)
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file", ErrUnsafeStatePath, path)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: %s has group/world permissions (%04o); expected 0600", ErrUnsafeStatePath, path, st.Mode().Perm())
	}
	if exactSize >= 0 && st.Size() != exactSize {
		return fmt.Errorf("%w: %s has size %d bytes; expected %d", ErrUnsafeStatePath, path, st.Size(), exactSize)
	}
	return nil
}

// EnsurePrivateDir ensures dirPath exists as a non-symlink 0700 directory.
func EnsurePrivateDir(dirPath string) error {
	st, err := os.Lstat(dirPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: lstat %s: %v", ErrUnsafeStatePath, dirPath, err)
		}
		parent := filepath.Dir(dirPath)
		if parent != "" && parent != "/" && parent != "." {
			if _, pErr := os.Lstat(parent); errors.Is(pErr, os.ErrNotExist) {
				if mkErr := os.MkdirAll(parent, 0o700); mkErr != nil {
					return fmt.Errorf("create parent directory %s: %w", parent, mkErr)
				}
			}
		}
		if mkErr := os.Mkdir(dirPath, 0o700); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
			return fmt.Errorf("create directory %s: %w", dirPath, mkErr)
		}
		st, err = os.Lstat(dirPath)
		if err != nil {
			return fmt.Errorf("%w: lstat %s after mkdir: %v", ErrUnsafeStatePath, dirPath, err)
		}
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s is a symlink", ErrUnsafeStatePath, dirPath)
	}
	if !st.Mode().IsDir() {
		return fmt.Errorf("%w: %s is not a directory", ErrUnsafeStatePath, dirPath)
	}
	if st.Mode().Perm() != 0o700 {
		if st.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("%w: %s has unsafe permissions %04o; expected 0700", ErrUnsafeStatePath, dirPath, st.Mode().Perm())
		}
		if err := os.Chmod(dirPath, 0o700); err != nil {
			return fmt.Errorf("chmod 0700 %s: %w", dirPath, err)
		}
	}
	return nil
}

// ParseFlatYAML parses Airlock's strict flat key: value YAML subset.
func ParseFlatYAML(raw []byte) (map[string]string, error) {
	if bytes.HasPrefix(raw, []byte("\xef\xbb\xbf")) {
		return nil, fmt.Errorf("%w: UTF-8 BOM is forbidden", ErrInvalidConfig)
	}
	text := string(raw)
	lines := strings.Split(text, "\n")
	out := make(map[string]string)

	for idx, rawLine := range lines {
		lineNo := idx + 1
		line := strings.TrimSuffix(rawLine, "\r")
		if strings.ContainsRune(line, '\r') {
			return nil, fmt.Errorf("%w: line %d contains stray CR character", ErrInvalidConfig, lineNo)
		}
		if strings.Trim(line, " \t") == "" {
			continue
		}
		trimmedLeft := strings.TrimLeft(line, " \t")
		if strings.HasPrefix(trimmedLeft, "#") {
			continue
		}

		m := flatLineRe.FindStringSubmatch(line)
		if m == nil {
			return nil, fmt.Errorf("%w: line %d does not match flat 'key: value' syntax", ErrInvalidConfig, lineNo)
		}
		key, rawVal := m[1], m[2]
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("%w: line %d contains duplicate key %q", ErrInvalidConfig, lineNo, key)
		}
		val, err := parseScalarValue(rawVal)
		if err != nil {
			return nil, fmt.Errorf("%w: line %d (%s): %v", ErrInvalidConfig, lineNo, key, err)
		}
		out[key] = val
	}
	return out, nil
}

func parseScalarValue(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("empty value")
	}
	switch raw[0] {
	case '"':
		if len(raw) < 2 || raw[len(raw)-1] != '"' {
			return "", errors.New("unterminated double-quoted string")
		}
		var b strings.Builder
		for i := 1; i < len(raw)-1; i++ {
			ch := raw[i]
			if ch == '"' {
				return "", errors.New("unescaped quote inside double-quoted string")
			}
			if ch == '\\' {
				i++
				if i >= len(raw)-1 {
					return "", errors.New("unterminated escape sequence in double-quoted string")
				}
				switch raw[i] {
				case '\\':
					b.WriteByte('\\')
				case '"':
					b.WriteByte('"')
				case 'n':
					b.WriteByte('\n')
				case 't':
					b.WriteByte('\t')
				default:
					return "", fmt.Errorf("unsupported escape \\%c in double-quoted string", raw[i])
				}
				continue
			}
			b.WriteByte(ch)
		}
		return b.String(), nil
	case '\'':
		if len(raw) < 2 || raw[len(raw)-1] != '\'' {
			return "", errors.New("unterminated single-quoted string")
		}
		inner := raw[1 : len(raw)-1]
		if strings.ContainsRune(inner, '\'') {
			return "", errors.New("inner single quote is forbidden in single-quoted string")
		}
		return inner, nil
	case '&', '*', '!', '[', '{', '|', '>':
		return "", fmt.Errorf("unquoted scalar may not start with %q", raw[0])
	default:
		if strings.ContainsRune(raw, '#') {
			return "", errors.New("unquoted scalar may not contain '#'")
		}
		return raw, nil
	}
}

// ParseConfigYAML parses and validates <AIRLOCK_HOME>/config.yaml over defaults.
func ParseConfigYAML(raw []byte) (Config, error) {
	kv, err := ParseFlatYAML(raw)
	if err != nil {
		return Config{}, err
	}
	cfg := DefaultConfig()
	for k, v := range kv {
		switch k {
		case "scrollback_lines":
			if !digitsRe.MatchString(v) {
				return Config{}, fmt.Errorf("%w: scrollback_lines %q must be a positive integer", ErrInvalidConfig, v)
			}
			n, convErr := strconv.Atoi(v)
			if convErr != nil || n < MinScrollbackLines || n > MaxScrollbackLines {
				return Config{}, fmt.Errorf("%w: scrollback_lines must be in %d..%d", ErrInvalidConfig, MinScrollbackLines, MaxScrollbackLines)
			}
			cfg.ScrollbackLines = n
		case "remote_terminal_enabled":
			switch v {
			case "true":
				cfg.RemoteTerminalEnabled = true
			case "false":
				cfg.RemoteTerminalEnabled = false
			default:
				return Config{}, fmt.Errorf("%w: remote_terminal_enabled must be 'true' or 'false'", ErrInvalidConfig)
			}
		case "workspace_roots":
			roots, rootErr := parseWorkspaceRoots(v)
			if rootErr != nil {
				return Config{}, rootErr
			}
			cfg.WorkspaceRoots = roots
		case "audit_retention_days":
			if !digitsRe.MatchString(v) {
				return Config{}, fmt.Errorf("%w: audit_retention_days %q must be a positive integer", ErrInvalidConfig, v)
			}
			n, convErr := strconv.Atoi(v)
			if convErr != nil || n < MinAuditRetentionDays || n > MaxAuditRetentionDays {
				return Config{}, fmt.Errorf("%w: audit_retention_days must be in %d..%d", ErrInvalidConfig, MinAuditRetentionDays, MaxAuditRetentionDays)
			}
			cfg.AuditRetentionDays = n
		default:
			return Config{}, fmt.Errorf("%w: unknown configuration key %q", ErrInvalidConfig, k)
		}
	}
	return cfg, nil
}

func parseWorkspaceRoots(raw string) ([]string, error) {
	if raw == "" {
		return []string{}, nil
	}
	parts := strings.Split(raw, ",")
	seen := make(map[string]struct{}, len(parts))
	roots := make([]string, 0, len(parts))
	for _, part := range parts {
		item := strings.TrimSpace(part)
		if item == "" {
			return nil, fmt.Errorf("%w: workspace_roots contains empty path entry", ErrInvalidConfig)
		}
		cleaned, err := cleanStrictAbsPath(item)
		if err != nil {
			return nil, fmt.Errorf("%w: workspace_roots entry %q is not a canonical absolute path", ErrInvalidConfig, item)
		}
		if _, exists := seen[cleaned]; !exists {
			seen[cleaned] = struct{}{}
			roots = append(roots, cleaned)
		}
	}
	return roots, nil
}

// LoadEffective reads <AIRLOCK_HOME>/config.yaml without mutating disk; returns DefaultConfig() and exists=false when absent.
func LoadEffective(paths Paths) (Config, bool, error) {
	homeInfo, err := os.Lstat(paths.Home)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return DefaultConfig(), false, nil
		}
		return Config{}, false, fmt.Errorf("%w: lstat %s: %v", ErrUnsafeStatePath, paths.Home, err)
	}
	if err := checkDirInfo(paths.Home, homeInfo); err != nil {
		return Config{}, false, err
	}

	st, err := os.Lstat(paths.ConfigFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return DefaultConfig(), false, nil
		}
		return Config{}, false, fmt.Errorf("%w: lstat %s: %v", ErrUnsafeStatePath, paths.ConfigFile, err)
	}
	if err := checkFileInfo(paths.ConfigFile, st, -1); err != nil {
		return Config{}, false, err
	}

	f, err := os.OpenFile(paths.ConfigFile, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return Config{}, false, fmt.Errorf("%w: open %s: %v", ErrUnsafeStatePath, paths.ConfigFile, err)
	}
	defer func() { _ = f.Close() }()

	raw, err := io.ReadAll(io.LimitReader(f, 64*1024))
	if err != nil {
		return Config{}, false, fmt.Errorf("read %s: %w", paths.ConfigFile, err)
	}
	cfg, err := ParseConfigYAML(raw)
	if err != nil {
		return Config{}, true, err
	}
	return cfg, true, nil
}

// FormatYAML renders cfg in Airlock's canonical flat YAML format.
func FormatYAML(cfg Config) string {
	rootsCSV := strings.Join(cfg.WorkspaceRoots, ",")
	var b strings.Builder
	b.WriteString("# Airlock user-global configuration (<AIRLOCK_HOME>/config.yaml, mode 0600)\n")
	fmt.Fprintf(&b, "scrollback_lines: %d\n", cfg.ScrollbackLines)
	fmt.Fprintf(&b, "remote_terminal_enabled: %t\n", cfg.RemoteTerminalEnabled)
	fmt.Fprintf(&b, "workspace_roots: %s\n", formatQuotedYAMLString(rootsCSV))
	fmt.Fprintf(&b, "audit_retention_days: %d\n", cfg.AuditRetentionDays)
	return b.String()
}

func formatQuotedYAMLString(s string) string {
	escaped := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\t", `\t`).Replace(s)
	return `"` + escaped + `"`
}

// InitConfig creates <AIRLOCK_HOME> (0700) and <AIRLOCK_HOME>/config.yaml (0600) with defaults, refusing to overwrite an existing config.yaml.
func InitConfig(paths Paths) error {
	if err := ValidateSocketPathBudget(paths.SocketPath); err != nil {
		return err
	}
	if err := EnsurePrivateDir(paths.Home); err != nil {
		return err
	}
	if _, err := os.Lstat(paths.ConfigFile); err == nil {
		return ErrConfigAlreadyExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: lstat %s: %v", ErrUnsafeStatePath, paths.ConfigFile, err)
	}

	content := []byte(FormatYAML(DefaultConfig()))
	tmpPath, err := writeTempFileSync(paths.Home, ".config.init.*", content)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmpPath) }()

	if err := os.Link(tmpPath, paths.ConfigFile); err != nil {
		if errors.Is(err, os.ErrExist) {
			return ErrConfigAlreadyExists
		}
		return fmt.Errorf("publish config.yaml: %w", err)
	}
	return syncDir(paths.Home)
}

// CheckResetTargetReadOnly validates <AIRLOCK_HOME>/config.yaml for 'airlock config reset --dry-run' without creating or modifying any files.
func CheckResetTargetReadOnly(paths Paths) (bool, error) {
	if err := ValidateSocketPathBudget(paths.SocketPath); err != nil {
		return false, err
	}
	homeInfo, err := os.Lstat(paths.Home)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("%w: lstat %s: %v", ErrUnsafeStatePath, paths.Home, err)
	}
	if err := checkDirInfo(paths.Home, homeInfo); err != nil {
		return false, err
	}
	st, err := os.Lstat(paths.ConfigFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("%w: lstat %s: %v", ErrUnsafeStatePath, paths.ConfigFile, err)
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return false, fmt.Errorf("%w: existing %s is not a regular file", ErrUnsafeStatePath, paths.ConfigFile)
	}
	return true, nil
}

// ResetConfig atomically resets <AIRLOCK_HOME>/config.yaml (0600) back to built-in defaults.
func ResetConfig(paths Paths) error {
	if err := ValidateSocketPathBudget(paths.SocketPath); err != nil {
		return err
	}
	if err := EnsurePrivateDir(paths.Home); err != nil {
		return err
	}
	if st, err := os.Lstat(paths.ConfigFile); err == nil {
		if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
			return fmt.Errorf("%w: existing %s is not a regular file", ErrUnsafeStatePath, paths.ConfigFile)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: lstat %s: %v", ErrUnsafeStatePath, paths.ConfigFile, err)
	}

	content := []byte(FormatYAML(DefaultConfig()))
	tmpPath, err := writeTempFileSync(paths.Home, ".config.reset.*", content)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := os.Rename(tmpPath, paths.ConfigFile); err != nil {
		return fmt.Errorf("replace config.yaml: %w", err)
	}
	cleanup = false
	return syncDir(paths.Home)
}

func writeTempFileSync(dir, pattern string, content []byte) (string, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpPath := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("chmod 0600 %s: %w", tmpPath, err)
	}
	if _, err := f.Write(content); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("write %s: %w", tmpPath, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("fsync %s: %w", tmpPath, err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("close %s: %w", tmpPath, err)
	}
	return tmpPath, nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return nil
	}
	defer func() { _ = d.Close() }()
	_ = d.Sync()
	return nil
}

// LoadRepoConfig parses repository-root /config.yaml unless AIRLOCK_IGNORE_LOCAL_CONFIG=1.
func LoadRepoConfig(repoRoot string, getenv func(string) string) (RepoConfig, bool, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if getenv("AIRLOCK_IGNORE_LOCAL_CONFIG") == "1" {
		return RepoConfig{}, false, nil
	}
	cfgPath := filepath.Join(repoRoot, "config.yaml")
	st, err := os.Lstat(cfgPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return RepoConfig{}, false, nil
		}
		return RepoConfig{}, false, err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return RepoConfig{}, false, fmt.Errorf("%w: %s must be a regular file", ErrUnsafeStatePath, cfgPath)
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return RepoConfig{}, false, err
	}
	kv, err := ParseFlatYAML(raw)
	if err != nil {
		return RepoConfig{}, true, err
	}
	var out RepoConfig
	for k, v := range kv {
		switch k {
		case "schema":
			if v != "aquarium.repo-config/v1" {
				return RepoConfig{}, true, fmt.Errorf("%w: unsupported repo config schema %q", ErrInvalidConfig, v)
			}
			out.Schema = v
		case "isolation_dir":
			cleaned, cleanErr := cleanStrictAbsPath(v)
			if cleanErr != nil {
				return RepoConfig{}, true, cleanErr
			}
			out.IsolationDir = cleaned
		default:
			return RepoConfig{}, true, fmt.Errorf("%w: unknown repo config key %q", ErrInvalidConfig, k)
		}
	}
	return out, true, nil
}
