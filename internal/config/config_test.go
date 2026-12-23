package config_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"airlock/internal/config"
)

func TestResolvePathsPrecedenceAndBudget(t *testing.T) {
	t.Parallel()

	envMap := func(kv map[string]string) func(string) string {
		return func(k string) string { return kv[k] }
	}

	p1, err := config.ResolvePaths(envMap(map[string]string{
		"AIRLOCK_HOME":     "/tmp/al-explicit",
		"ROOT_KERNEL_HOME": "/tmp/rk",
		"HOME":             "/Users/alice",
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if p1.Home != "/tmp/al-explicit" || p1.SocketPath != "/tmp/al-explicit/run/airlock.sock" {
		t.Fatalf("unexpected AIRLOCK_HOME paths: %#v", p1)
	}

	p2, err := config.ResolvePaths(envMap(map[string]string{
		"ROOT_KERNEL_HOME": "/tmp/rk",
		"HOME":             "/Users/alice",
	}))
	if err != nil || p2.Home != "/tmp/rk/airlock" {
		t.Fatalf("unexpected ROOT_KERNEL_HOME resolution: %#v, err=%v", p2, err)
	}

	p3, err := config.ResolvePaths(envMap(map[string]string{
		"HOME": "/Users/alice",
	}))
	if err != nil || p3.Home != "/Users/alice/.root-kernel/airlock" {
		t.Fatalf("unexpected HOME fallback resolution: %#v, err=%v", p3, err)
	}
	if err := config.ValidateSocketPathBudget(p3.SocketPath); err != nil {
		t.Fatalf("standard macOS user socket path should fit <= 103 bytes: %v", err)
	}

	overlong := "/" + strings.Repeat("a", 95) + "/run/airlock.sock"
	if err := config.ValidateSocketPathBudget(overlong); !errors.Is(err, config.ErrSocketPathTooLong) {
		t.Fatalf("expected ErrSocketPathTooLong, got %v", err)
	}

	if _, err := config.ResolvePaths(envMap(map[string]string{"AIRLOCK_HOME": "relative/path"})); !errors.Is(err, config.ErrUnsafeStatePath) {
		t.Fatalf("expected relative AIRLOCK_HOME rejection, got %v", err)
	}
	if _, err := config.ResolvePaths(envMap(map[string]string{"AIRLOCK_HOME": "/tmp/al/../escape"})); !errors.Is(err, config.ErrUnsafeStatePath) {
		t.Fatalf("expected .. segment rejection, got %v", err)
	}
}

func TestStrictFlatYAMLParser(t *testing.T) {
	t.Parallel()

	valid := strings.Join([]string{
		"# comment line",
		"",
		"scrollback_lines: 1200",
		"remote_terminal_enabled: true",
		`workspace_roots: "/Users/example/src/a,/Users/example/src/b"`,
		"audit_retention_days: '30'",
		"",
	}, "\r\n")

	cfg, err := config.ParseConfigYAML([]byte(valid))
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if cfg.ScrollbackLines != 1200 || !cfg.RemoteTerminalEnabled || cfg.AuditRetentionDays != 30 {
		t.Fatalf("unexpected parsed config: %#v", cfg)
	}
	if len(cfg.WorkspaceRoots) != 2 || cfg.WorkspaceRoots[0] != "/Users/example/src/a" || cfg.WorkspaceRoots[1] != "/Users/example/src/b" {
		t.Fatalf("unexpected workspace_roots: %#v", cfg.WorkspaceRoots)
	}

	badInputs := []struct {
		name string
		raw  string
	}{
		{"utf8-bom", "\xef\xbb\xbfscrollback_lines: 500\n"},
		{"stray-cr", "scrollback_lines: 500\r\r\n"},
		{"duplicate-key", "scrollback_lines: 500\nscrollback_lines: 600\n"},
		{"inline-comment-unquoted", "scrollback_lines: 500 # trailing\n"},
		{"flow-list", "workspace_roots: [/Users/a]\n"},
		{"inner-single-quote", "workspace_roots: '/Users/a'b'\n"},
		{"bad-escape", `workspace_roots: "/Users/\x"` + "\n"},
		{"out-of-range-scrollback", "scrollback_lines: 32\n"},
		{"out-of-range-retention", "audit_retention_days: 0\n"},
		{"relative-workspace", `workspace_roots: "relative/dir"` + "\n"},
		{"dotdot-workspace", `workspace_roots: "/Users/a/../b"` + "\n"},
		{"unknown-key", "mystery_flag: true\n"},
	}

	for _, tc := range badInputs {
		if _, err := config.ParseConfigYAML([]byte(tc.raw)); !errors.Is(err, config.ErrInvalidConfig) && !errors.Is(err, config.ErrUnsafeStatePath) {
			t.Fatalf("case %s: expected ErrInvalidConfig, got %v", tc.name, err)
		}
	}
}

func TestConfigLifecycleAndPermissionChecks(t *testing.T) {
	t.Parallel()

	tmpBase, err := os.MkdirTemp("/tmp", "al-cfg-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpBase) })

	home := filepath.Join(tmpBase, "home")
	paths, err := config.ResolvePaths(func(k string) string {
		if k == "AIRLOCK_HOME" {
			return home
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}

	// Read-only calls on non-existent home create zero directories or files.
	if err := config.InspectStateRootReadOnly(paths); err != nil {
		t.Fatalf("absent home should pass read-only check: %v", err)
	}
	eff, exists, err := config.LoadEffective(paths)
	if err != nil || exists || eff.ScrollbackLines != config.DefaultScrollbackLines {
		t.Fatalf("LoadEffective on absent home failed: exists=%v err=%v cfg=%#v", exists, err, eff)
	}
	if _, statErr := os.Lstat(home); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("read-only checks must not create AIRLOCK_HOME")
	}

	// Init creates 0700 home and 0600 config.yaml; second init refuses with ErrConfigAlreadyExists.
	if err := config.InitConfig(paths); err != nil {
		t.Fatalf("InitConfig failed: %v", err)
	}
	homeSt, err := os.Lstat(paths.Home)
	if err != nil || homeSt.Mode().Perm() != 0o700 {
		t.Fatalf("expected 0700 home, got err=%v mode=%v", err, homeSt)
	}
	cfgSt, err := os.Lstat(paths.ConfigFile)
	if err != nil || cfgSt.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 config.yaml, got err=%v mode=%v", err, cfgSt)
	}
	if err := config.InitConfig(paths); !errors.Is(err, config.ErrConfigAlreadyExists) {
		t.Fatalf("second InitConfig must return ErrConfigAlreadyExists, got %v", err)
	}

	// Modify config, verify LoadEffective sees it, then ResetConfig restores defaults.
	if err := os.WriteFile(paths.ConfigFile, []byte("scrollback_lines: 900\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	eff, exists, err = config.LoadEffective(paths)
	if err != nil || !exists || eff.ScrollbackLines != 900 {
		t.Fatalf("expected scrollback_lines 900, got %#v exists=%v err=%v", eff, exists, err)
	}
	if err := config.ResetConfig(paths); err != nil {
		t.Fatalf("ResetConfig failed: %v", err)
	}
	eff, exists, err = config.LoadEffective(paths)
	if err != nil || !exists || eff.ScrollbackLines != config.DefaultScrollbackLines {
		t.Fatalf("ResetConfig did not restore default scrollback_lines: %#v err=%v", eff, err)
	}

	// Group-readable permission drift must fail closed.
	if err := os.Chmod(paths.ConfigFile, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := config.InspectStateRootReadOnly(paths); !errors.Is(err, config.ErrUnsafeStatePath) {
		t.Fatalf("expected ErrUnsafeStatePath on 0644 config.yaml, got %v", err)
	}
}
