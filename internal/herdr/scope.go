package herdr

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// canonicalRefQuickRe matches Gul I5 aq:<ns>:<kind>:<value> identifiers (<= 256 ASCII bytes).
var canonicalRefQuickRe = regexp.MustCompile(`^aq:[a-z][a-z0-9]{0,31}:[a-z][a-z0-9-]{0,31}:[A-Za-z0-9][A-Za-z0-9._-]{0,186}$`)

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

// IsAgentAllocatedLabels reports whether hc pane labels mark the pane as an agent-allocated terminal
// (subagent_pane == "1" or valid aq:* correlation metadata on hc pane labels).
func IsAgentAllocatedLabels(labels map[string]string) bool {
	if len(labels) == 0 {
		return false
	}
	if labels["subagent_pane"] == "1" {
		return true
	}
	for k, v := range labels {
		if k == "aq_context" || k == "context_refs" || strings.HasPrefix(k, "aq:") || strings.HasPrefix(k, "aq_") {
			for _, token := range splitCandidateRefs(v) {
				if len(token) <= 256 && canonicalRefQuickRe.MatchString(token) {
					return true
				}
			}
		}
	}
	return false
}

// IsWorkspaceAllowed reports whether cwd resolves inside any configured workspace_roots entry.
func IsWorkspaceAllowed(cwd string, workspaceRoots []string, realpath RealpathFunc) bool {
	if cwd == "" || len(workspaceRoots) == 0 {
		return false
	}
	if realpath == nil {
		realpath = DefaultRealpath
	}
	canonCwd, err := realpath(cwd)
	if err != nil || !strings.HasPrefix(canonCwd, "/") {
		return false
	}
	for _, root := range workspaceRoots {
		if root == "" {
			continue
		}
		canonRoot, rootErr := realpath(root)
		if rootErr != nil || !strings.HasPrefix(canonRoot, "/") {
			continue
		}
		if canonRoot == "/" {
			return true
		}
		if canonCwd == canonRoot || strings.HasPrefix(canonCwd, canonRoot+"/") {
			return true
		}
	}
	return false
}

// IsTerminalAllowed enforces Airlock's pane scoping boundary: a terminal is visible if and only if
// its hc labels mark it as an agent-allocated pane OR its canonical realpath(cwd) is inside workspace_roots.
// Arbitrary personal interactive shells outside workspace_roots are always excluded.
func IsTerminalAllowed(term RawTerminal, workspaceRoots []string, realpath RealpathFunc) bool {
	if ValidatePaneID(term.Address) != nil {
		return false
	}
	if IsAgentAllocatedLabels(term.Labels) {
		return true
	}
	return IsWorkspaceAllowed(term.Cwd, workspaceRoots, realpath)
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
