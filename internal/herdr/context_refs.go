package herdr

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"airlock/internal/config"
)

const (
	// MaxContextRefsPerPane is the Gul I5 per-pane deduplicated context_refs ceiling.
	MaxContextRefsPerPane = 16
	// MaxContextRefBytes is the Gul I5 per-ref ASCII byte ceiling.
	MaxContextRefBytes = 256
)

var canonicalContextRefRe = regexp.MustCompile(`^aq:[a-z][a-z0-9]{0,31}:[a-z][a-z0-9-]{0,31}:[A-Za-z0-9][A-Za-z0-9._-]{0,186}$`)

// RealpathFunc resolves a filesystem path to its canonical symlink-free absolute path.
type RealpathFunc func(path string) (string, error)

// DefaultRealpath resolves symlinks via filepath.EvalSymlinks.
func DefaultRealpath(path string) (string, error) {
	if !strings.HasPrefix(path, "/") {
		return "", os.ErrInvalid
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	return filepath.Clean(resolved), nil
}

// IsValidContextRef reports whether ref conforms to Gul I5 canonical context_ref grammar (<= 256 ASCII bytes).
func IsValidContextRef(ref string) bool {
	if len(ref) == 0 || len(ref) > MaxContextRefBytes {
		return false
	}
	return canonicalContextRefRe.MatchString(ref)
}

// FormatGitRepoRef derives aq:git:repo:<sha256_hex(canonicalGitCommonDir)> per Gul Rev 1.7.0 §7.3.
func FormatGitRepoRef(canonicalGitCommonDir string) string {
	sum := sha256.Sum256([]byte(canonicalGitCommonDir))
	return "aq:git:repo:" + hex.EncodeToString(sum[:])
}

// FormatGitWorktreeRef derives aq:git:worktree:<sha256_hex(canonicalTopLevel)> per Gul Rev 1.7.0 §7.3.
func FormatGitWorktreeRef(canonicalTopLevel string) string {
	sum := sha256.Sum256([]byte(canonicalTopLevel))
	return "aq:git:worktree:" + hex.EncodeToString(sum[:])
}

// GitWorkspaceInfo holds resolved Git repository root, checkout root, and I5 context_refs for a directory.
type GitWorkspaceInfo struct {
	CommonDir        string
	TopLevel         string
	RepoRoot         string
	IsLinkedWorktree bool
	Refs             []string
}

// GitRefResolver resolves aq:git:{repo,worktree} refs for a pane's working directory.
type GitRefResolver interface {
	ResolveGitRefs(ctx context.Context, cwd string) []string
}

// GitWorkspaceResolver optionally provides full Git repo/worktree path metadata alongside aq:git:* refs.
type GitWorkspaceResolver interface {
	GitRefResolver
	ResolveGitWorkspace(ctx context.Context, cwd string) GitWorkspaceInfo
}

// CachedExecGitRefResolver resolves and caches Git repo and worktree refs per canonical cwd.
type CachedExecGitRefResolver struct {
	Realpath RealpathFunc
	Environ  func() []string

	mu    sync.Mutex
	cache map[string]GitWorkspaceInfo
}

// NewCachedExecGitRefResolver returns a thread-safe cached Git project/worktree ref resolver.
func NewCachedExecGitRefResolver(realpath RealpathFunc, environ func() []string) *CachedExecGitRefResolver {
	if realpath == nil {
		realpath = DefaultRealpath
	}
	if environ == nil {
		environ = os.Environ
	}
	return &CachedExecGitRefResolver{
		Realpath: realpath,
		Environ:  environ,
		cache:    make(map[string]GitWorkspaceInfo),
	}
}

// ResolveGitWorkspace queries git rev-parse once per canonical cwd and returns repo/worktree paths plus aq:git:* refs.
func (r *CachedExecGitRefResolver) ResolveGitWorkspace(ctx context.Context, cwd string) GitWorkspaceInfo {
	if cwd == "" {
		return GitWorkspaceInfo{}
	}
	canonCwd, err := r.Realpath(cwd)
	if err != nil || canonCwd == "" {
		return GitWorkspaceInfo{}
	}

	r.mu.Lock()
	if cached, ok := r.cache[canonCwd]; ok {
		cp := cached
		cp.Refs = append([]string(nil), cached.Refs...)
		r.mu.Unlock()
		return cp
	}
	r.mu.Unlock()

	runCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	cmd := exec.CommandContext(
		runCtx,
		"git",
		"-C", canonCwd,
		"rev-parse",
		"--path-format=absolute",
		"--git-common-dir",
		"--show-toplevel",
	)
	env := config.StripAquariumContextEnv(r.Environ())
	env = append(env, "GIT_TERMINAL_PROMPT=0")
	cmd.Env = env
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		// Never poison the cache on canceled or timed-out requests.
		if ctx.Err() == nil && runCtx.Err() == nil {
			r.mu.Lock()
			r.cache[canonCwd] = GitWorkspaceInfo{}
			r.mu.Unlock()
		}
		return GitWorkspaceInfo{}
	}

	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	var info GitWorkspaceInfo
	if len(lines) >= 1 {
		commonDir := strings.TrimSpace(lines[0])
		if resolvedCommon, err := r.Realpath(commonDir); err == nil && resolvedCommon != "" {
			info.CommonDir = resolvedCommon
			info.Refs = append(info.Refs, FormatGitRepoRef(resolvedCommon))
		}
	}
	if len(lines) >= 2 {
		topLevel := strings.TrimSpace(lines[1])
		if resolvedTop, err := r.Realpath(topLevel); err == nil && resolvedTop != "" {
			info.TopLevel = resolvedTop
			info.Refs = append(info.Refs, FormatGitWorktreeRef(resolvedTop))
		}
	}
	if info.CommonDir != "" {
		if filepath.Base(info.CommonDir) == ".git" {
			info.RepoRoot = filepath.Dir(info.CommonDir)
		} else {
			info.RepoRoot = info.CommonDir
		}
	} else if info.TopLevel != "" {
		info.RepoRoot = info.TopLevel
	}
	if info.TopLevel != "" && info.RepoRoot != "" && info.TopLevel != info.RepoRoot {
		info.IsLinkedWorktree = true
	}

	r.mu.Lock()
	r.cache[canonCwd] = info
	r.mu.Unlock()
	cp := info
	cp.Refs = append([]string(nil), info.Refs...)
	return cp
}

// ResolveGitRefs queries git rev-parse once per canonical cwd and returns canonical aq:git:{repo,worktree} refs.
func (r *CachedExecGitRefResolver) ResolveGitRefs(ctx context.Context, cwd string) []string {
	return r.ResolveGitWorkspace(ctx, cwd).Refs
}

func resolveGitWorkspaceHelper(ctx context.Context, resolver GitRefResolver, cwd string) GitWorkspaceInfo {
	if resolver == nil || cwd == "" {
		return GitWorkspaceInfo{}
	}
	if wsRes, ok := resolver.(GitWorkspaceResolver); ok {
		return wsRes.ResolveGitWorkspace(ctx, cwd)
	}
	refs := resolver.ResolveGitRefs(ctx, cwd)
	return GitWorkspaceInfo{Refs: refs}
}

// ParseAquariumContextEnv extracts up to 16 valid deduplicated aq:* refs from AQUARIUM_CONTEXT JSON or comma-separated strings.
func ParseAquariumContextEnv(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 8192 {
		return []string{}
	}

	var candidates []string
	if strings.HasPrefix(trimmed, "{") {
		var envelope struct {
			Refs []string `json:"refs"`
		}
		if err := json.Unmarshal([]byte(trimmed), &envelope); err == nil {
			candidates = append(candidates, envelope.Refs...)
		}
	} else {
		candidates = append(candidates, splitCandidateRefs(trimmed)...)
	}

	return DeduplicateValidContextRefs(candidates)
}

// DeduplicateValidContextRefs filters invalid refs, deduplicates preserving order, and caps at 16 entries.
func DeduplicateValidContextRefs(candidates []string) []string {
	out := make([]string, 0, len(candidates))
	seen := make(map[string]struct{}, len(candidates))
	for _, item := range candidates {
		ref := strings.TrimSpace(item)
		if !IsValidContextRef(ref) {
			continue
		}
		if _, exists := seen[ref]; exists {
			continue
		}
		seen[ref] = struct{}{}
		out = append(out, ref)
		if len(out) >= MaxContextRefsPerPane {
			break
		}
	}
	return out
}

// ExtractPaneContextRefs projects observation-only I5 context_refs for a herdr-core terminal using its effective working directory.
func ExtractPaneContextRefs(ctx context.Context, term RawTerminal, gitResolver GitRefResolver) []string {
	var raw []string
	effCwd := term.EffectiveCwd()
	if gitResolver != nil && effCwd != "" {
		raw = append(raw, gitResolver.ResolveGitRefs(ctx, effCwd)...)
	}
	if len(term.Labels) > 0 {
		keys := make([]string, 0, len(term.Labels))
		for k := range term.Labels {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			val := strings.TrimSpace(term.Labels[k])
			if strings.HasPrefix(val, "{") {
				raw = append(raw, ParseAquariumContextEnv(val)...)
			} else {
				raw = append(raw, splitCandidateRefs(val)...)
			}
			if IsValidContextRef(k) {
				raw = append(raw, k)
			}
		}
	}
	return DeduplicateValidContextRefs(raw)
}

func splitCandidateRefs(raw string) []string {
	return strings.FieldsFunc(raw, func(r rune) bool {
		switch r {
		case ',', ' ', '\t', '\n', '\r', '"', '[', ']', '{', '}':
			return true
		default:
			return false
		}
	})
}
