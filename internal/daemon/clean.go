package daemon

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"airlock/internal/config"
)

// ErrInvalidCleanUsage indicates malformed or conflicting airlock clean arguments.
var ErrInvalidCleanUsage = errors.New("invalid airlock clean usage")

var olderThanRe = regexp.MustCompile(`^[1-9][0-9]*d$`)

// CleanMaxDays bounds --older-than <Nd> so duration arithmetic never overflows.
const CleanMaxDays = 36500

// CleanOptions specifies global-scope pruning rules for airlock clean.
type CleanOptions struct {
	All           bool
	OlderThan     string
	OlderThanDays int
	DryRun        bool
	Now           time.Time
}

// CleanReport summarizes global-scope cleanup results while always preserving config.yaml.
type CleanReport struct {
	Scope           string `json:"scope"`
	DryRun          bool   `json:"dry_run"`
	DeletedCount    int    `json:"deleted_count"`
	PreservedConfig bool   `json:"preserved_config"`
}

// ParseCleanSelector validates mutually exclusive --all vs --older-than <Nd> arguments.
func ParseCleanSelector(all bool, olderThanSet bool, olderThanRaw string, dryRun bool, now time.Time) (CleanOptions, error) {
	if all && olderThanSet {
		return CleanOptions{}, fmt.Errorf("%w: --all and --older-than are mutually exclusive", ErrInvalidCleanUsage)
	}
	if !all && !olderThanSet {
		return CleanOptions{}, fmt.Errorf("%w: either --all or --older-than <Nd> is required", ErrInvalidCleanUsage)
	}
	if now.IsZero() {
		now = time.Now()
	}

	opts := CleanOptions{
		All:    all,
		DryRun: dryRun,
		Now:    now,
	}
	if olderThanSet {
		if !olderThanRe.MatchString(olderThanRaw) {
			return CleanOptions{}, fmt.Errorf("%w: --older-than %q must match <Nd> (positive integer days, e.g. 7d)", ErrInvalidCleanUsage, olderThanRaw)
		}
		numStr := strings.TrimSuffix(olderThanRaw, "d")
		days, err := strconv.Atoi(numStr)
		if err != nil || days < 1 || days > CleanMaxDays {
			return CleanOptions{}, fmt.Errorf("%w: --older-than %q exceeds supported duration range", ErrInvalidCleanUsage, olderThanRaw)
		}
		opts.OlderThan = olderThanRaw
		opts.OlderThanDays = days
	}
	return opts, nil
}

// CleanGlobal prunes expendable global runtime logs, temp artifacts, and dead socket remnants under <AIRLOCK_HOME>,
// making zero writes on --dry-run or absent <AIRLOCK_HOME> and always preserving <AIRLOCK_HOME>/config.yaml.
func CleanGlobal(paths config.Paths, opts CleanOptions) (CleanReport, error) {
	if err := config.ValidateSocketPathBudget(paths.SocketPath); err != nil {
		return CleanReport{}, err
	}
	if err := config.InspectStateRootReadOnly(paths); err != nil {
		return CleanReport{}, err
	}

	report := CleanReport{
		Scope:           "global",
		DryRun:          opts.DryRun,
		DeletedCount:    0,
		PreservedConfig: true,
	}

	if _, err := os.Lstat(paths.Home); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return report, nil
		}
		return CleanReport{}, err
	}

	daemonLocked, _, err := InspectLockReadOnly(paths.LockPath)
	if err != nil {
		return CleanReport{}, err
	}

	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	var cutoff time.Time
	if !opts.All {
		cutoff = now.Add(-time.Duration(opts.OlderThanDays) * 24 * time.Hour)
	}
	matchesAge := func(st os.FileInfo) bool {
		if opts.All {
			return true
		}
		return st.ModTime().Before(cutoff)
	}

	var candidates []string

	// 1. Stale hidden temp files directly inside <AIRLOCK_HOME> (never config.yaml or instance_id).
	if entries, readErr := os.ReadDir(paths.Home); readErr == nil {
		for _, de := range entries {
			name := de.Name()
			if name == "config.yaml" || name == "instance_id" || name == "run" || name == "logs" {
				continue
			}
			full := filepath.Join(paths.Home, name)
			st, stErr := os.Lstat(full)
			if stErr != nil || st.Mode()&os.ModeSymlink != 0 {
				continue
			}
			if st.Mode().IsRegular() && strings.HasPrefix(name, ".") && matchesAge(st) {
				candidates = append(candidates, full)
			} else if st.Mode().IsDir() && (name == "cache" || name == "tmp") {
				subFiles, subErr := collectPrunableFiles(full, matchesAge)
				if subErr != nil {
					return CleanReport{}, subErr
				}
				candidates = append(candidates, subFiles...)
			}
		}
	}

	// 2. <AIRLOCK_HOME>/logs/: prune archived takeover-audit*.jsonl logs; when daemon is stopped, also prune takeover-audit.jsonl and daemon.log.
	if logEntries, readErr := os.ReadDir(paths.LogsDir); readErr == nil {
		for _, de := range logEntries {
			name := de.Name()
			if daemonLocked && (name == "daemon.log" || name == "takeover-audit.jsonl") {
				continue
			}
			full := filepath.Join(paths.LogsDir, name)
			st, stErr := os.Lstat(full)
			if stErr != nil {
				continue
			}
			if st.Mode()&os.ModeSymlink != 0 {
				return CleanReport{}, fmt.Errorf("%w: symlink %s inside logs", config.ErrUnsafeStatePath, full)
			}
			if st.Mode().IsRegular() && matchesAge(st) {
				candidates = append(candidates, full)
			}
		}
	}

	// 3. <AIRLOCK_HOME>/run/: when no live daemon holds airlock.lock, prune dead airlock.sock, unlocked airlock.lock, and stale temp files.
	if !daemonLocked {
		if runEntries, readErr := os.ReadDir(paths.RunDir); readErr == nil {
			for _, de := range runEntries {
				name := de.Name()
				if name == "stepup.key" {
					continue
				}
				full := filepath.Join(paths.RunDir, name)
				st, stErr := os.Lstat(full)
				if stErr != nil {
					continue
				}
				if st.Mode()&os.ModeSymlink != 0 {
					return CleanReport{}, fmt.Errorf("%w: symlink %s inside run", config.ErrUnsafeStatePath, full)
				}
				isDeadSock := name == "airlock.sock" && st.Mode()&os.ModeSocket != 0
				isStaleFile := st.Mode().IsRegular() && (name == "airlock.lock" || strings.HasPrefix(name, "."))
				if (isDeadSock || isStaleFile) && matchesAge(st) {
					candidates = append(candidates, full)
				}
			}
		}
	}

	for _, target := range candidates {
		if opts.DryRun {
			report.DeletedCount++
			continue
		}
		if err := os.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
			return CleanReport{}, fmt.Errorf("remove %s: %w", target, err)
		}
		report.DeletedCount++
	}

	return report, nil
}

func collectPrunableFiles(dir string, matchesAge func(os.FileInfo) bool) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, de := range entries {
		full := filepath.Join(dir, de.Name())
		st, stErr := os.Lstat(full)
		if stErr != nil {
			continue
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: symlink %s", config.ErrUnsafeStatePath, full)
		}
		if st.Mode().IsDir() {
			nested, nErr := collectPrunableFiles(full, matchesAge)
			if nErr != nil {
				return nil, nErr
			}
			out = append(out, nested...)
		} else if st.Mode().IsRegular() && matchesAge(st) {
			out = append(out, full)
		}
	}
	return out, nil
}
