package herdr

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"airlock/internal/daemon"
)

const (
	// MaxContextRefsPerPane is the Gul I5 per-pane deduplicated context_refs ceiling.
	MaxContextRefsPerPane = 16
	// MaxContextRefBytes is the Gul I5 per-ref ASCII byte ceiling.
	MaxContextRefBytes = 256
)

var canonicalContextRefRe = regexp.MustCompile(`^aq:[a-z][a-z0-9]{0,31}:[a-z][a-z0-9-]{0,31}:[A-Za-z0-9][A-Za-z0-9._-]{0,186}$`)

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

// GitRefResolver resolves aq:git:{repo,worktree} refs for a pane's working directory.
type GitRefResolver interface {
	ResolveGitRefs(ctx context.Context, cwd string) []string
}

// CachedExecGitRefResolver resolves and caches Git repo and worktree refs per canonical cwd.
type CachedExecGitRefResolver struct {
	Realpath RealpathFunc
	Environ  func() []string

	mu    sync.Mutex
	cache map[string][]string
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
		cache:    make(map[string][]string),
	}
}

// ResolveGitRefs queries git rev-parse once per canonical cwd and returns canonical aq:git:{repo,worktree} refs.
func (r *CachedExecGitRefResolver) ResolveGitRefs(ctx context.Context, cwd string) []string {
	if cwd == "" {
		return nil
	}
	canonCwd, err := r.Realpath(cwd)
	if err != nil || canonCwd == "" {
		return nil
	}

	r.mu.Lock()
	if cached, ok := r.cache[canonCwd]; ok {
		out := append([]string(nil), cached...)
		r.mu.Unlock()
		return out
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
	env := daemon.StripAquariumContextEnv(r.Environ())
	env = append(env, "GIT_TERMINAL_PROMPT=0")
	cmd.Env = env
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		r.mu.Lock()
		r.cache[canonCwd] = nil
		r.mu.Unlock()
		return nil
	}

	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	var refs []string
	if len(lines) >= 1 {
		commonDir := strings.TrimSpace(lines[0])
		if resolvedCommon, err := r.Realpath(commonDir); err == nil && resolvedCommon != "" {
			refs = append(refs, FormatGitRepoRef(resolvedCommon))
		}
	}
	if len(lines) >= 2 {
		topLevel := strings.TrimSpace(lines[1])
		if resolvedTop, err := r.Realpath(topLevel); err == nil && resolvedTop != "" {
			refs = append(refs, FormatGitWorktreeRef(resolvedTop))
		}
	}

	r.mu.Lock()
	r.cache[canonCwd] = refs
	r.mu.Unlock()
	return append([]string(nil), refs...)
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

// ExtractPaneContextRefs projects observation-only I5 context_refs for a scoped terminal.
func ExtractPaneContextRefs(ctx context.Context, term RawTerminal, gitResolver GitRefResolver) []string {
	var raw []string
	if gitResolver != nil && term.Cwd != "" {
		raw = append(raw, gitResolver.ResolveGitRefs(ctx, term.Cwd)...)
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
