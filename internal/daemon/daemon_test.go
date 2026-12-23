package daemon_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"airlock/internal/config"
	"airlock/internal/daemon"
	"airlock/internal/security"
)

func TestStripAquariumContextEnv(t *testing.T) {
	t.Parallel()

	in := []string{
		"PATH=/usr/bin:/bin",
		`AQUARIUM_CONTEXT={"v":1,"refs":["aq:aquarium:epic:EPIC-001"]}`,
		"HOME=/Users/example",
		"AQUARIUM_CONTEXT=",
	}
	got := daemon.StripAquariumContextEnv(in)
	if len(got) != 2 || got[0] != "PATH=/usr/bin:/bin" || got[1] != "HOME=/Users/example" {
		t.Fatalf("AQUARIUM_CONTEXT was not stripped cleanly: %#v", got)
	}
}

func TestEnsureInstanceIDAndStepupKeyPermissions(t *testing.T) {
	t.Parallel()

	tmpBase, err := os.MkdirTemp("/tmp", "al-dmn-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpBase) })

	paths, err := config.ResolvePaths(func(k string) string {
		if k == "AIRLOCK_HOME" {
			return filepath.Join(tmpBase, "home")
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}

	id1, err := daemon.EnsureInstanceID(paths)
	if err != nil || len(id1) != 36 {
		t.Fatalf("EnsureInstanceID failed: id=%q err=%v", id1, err)
	}
	id2, err := daemon.EnsureInstanceID(paths)
	if err != nil || id2 != id1 {
		t.Fatalf("instance_id must persist across calls: id1=%q id2=%q err=%v", id1, id2, err)
	}

	key1, err := security.EnsureStepupKey(paths.StepupKeyPath)
	if err != nil || len(key1) != security.StepupKeySize {
		t.Fatalf("EnsureStepupKey failed: len=%d err=%v", len(key1), err)
	}
	st, err := os.Lstat(paths.StepupKeyPath)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 stepup.key, got err=%v mode=%v", err, st)
	}

	// Relaxed mode on stepup.key must fail closed.
	if err := os.Chmod(paths.StepupKeyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := security.EnsureStepupKey(paths.StepupKeyPath); !errors.Is(err, security.ErrInvalidStepupKey) {
		t.Fatalf("expected ErrInvalidStepupKey on 0644 key, got %v", err)
	}
}

func TestCleanSelectorAndGlobalCleanupPreservesConfig(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)

	badCases := []struct {
		all      bool
		olderSet bool
		older    string
	}{
		{false, false, ""},
		{true, true, "7d"},
		{false, true, "0d"},
		{false, true, "-3d"},
		{false, true, "12h"},
		{false, true, "999999999999999999999d"},
	}
	for _, tc := range badCases {
		if _, err := daemon.ParseCleanSelector(tc.all, tc.olderSet, tc.older, false, now); !errors.Is(err, daemon.ErrInvalidCleanUsage) {
			t.Fatalf("expected ErrInvalidCleanUsage for %+v, got %v", tc, err)
		}
	}

	tmpBase, err := os.MkdirTemp("/tmp", "al-cln-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpBase) })

	paths, err := config.ResolvePaths(func(k string) string {
		if k == "AIRLOCK_HOME" {
			return filepath.Join(tmpBase, "home")
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := config.InitConfig(paths); err != nil {
		t.Fatal(err)
	}
	if err := config.EnsurePrivateDir(paths.LogsDir); err != nil {
		t.Fatal(err)
	}
	if err := config.EnsurePrivateDir(paths.RunDir); err != nil {
		t.Fatal(err)
	}

	oldAudit := filepath.Join(paths.LogsDir, "takeover-audit.2026-12-01.jsonl")
	recentAudit := filepath.Join(paths.LogsDir, "takeover-audit.2026-12-23.jsonl")
	if err := os.WriteFile(oldAudit, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(recentAudit, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldTime := now.Add(-10 * 24 * time.Hour)
	recentTime := now.Add(-1 * time.Hour)
	if err := os.Chtimes(oldAudit, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(recentAudit, recentTime, recentTime); err != nil {
		t.Fatal(err)
	}

	// Dry-run makes zero deletions.
	drySel, err := daemon.ParseCleanSelector(true, false, "", true, now)
	if err != nil {
		t.Fatal(err)
	}
	dryRep, err := daemon.CleanGlobal(paths, drySel)
	if err != nil || !dryRep.DryRun || dryRep.DeletedCount != 2 || !dryRep.PreservedConfig {
		t.Fatalf("unexpected dry-run report: %+v err=%v", dryRep, err)
	}
	if _, err := os.Lstat(oldAudit); err != nil {
		t.Fatalf("dry-run must not delete files: %v", err)
	}

	// --older-than 7d deletes only oldAudit and preserves recentAudit + config.yaml.
	ageSel, err := daemon.ParseCleanSelector(false, true, "7d", false, now)
	if err != nil {
		t.Fatal(err)
	}
	ageRep, err := daemon.CleanGlobal(paths, ageSel)
	if err != nil || ageRep.DeletedCount != 1 {
		t.Fatalf("expected 1 file deleted by --older-than 7d, got %+v err=%v", ageRep, err)
	}
	if _, err := os.Lstat(oldAudit); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected oldAudit deleted")
	}
	if _, err := os.Lstat(recentAudit); err != nil {
		t.Fatalf("expected recentAudit preserved: %v", err)
	}

	// While an active flock is held on airlock.lock, active takeover-audit.jsonl and daemon.log are preserved even under --all.
	activeAudit := paths.AuditLogPath
	if err := os.WriteFile(activeAudit, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lockF, err := os.OpenFile(paths.LockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = unix.Flock(int(lockF.Fd()), unix.LOCK_UN)
		_ = lockF.Close()
	}()
	if err := unix.Flock(int(lockF.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}

	allSel, err := daemon.ParseCleanSelector(true, false, "", false, now)
	if err != nil {
		t.Fatal(err)
	}
	allRep, err := daemon.CleanGlobal(paths, allSel)
	if err != nil || allRep.DeletedCount != 1 {
		t.Fatalf("expected only archived log deleted while daemon locked, got %+v err=%v", allRep, err)
	}
	if _, err := os.Lstat(activeAudit); err != nil {
		t.Fatalf("active takeover-audit.jsonl must be preserved while locked: %v", err)
	}
	if _, err := os.Lstat(paths.ConfigFile); err != nil {
		t.Fatalf("config.yaml must always be preserved: %v", err)
	}
}
