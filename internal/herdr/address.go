package herdr

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

const (
	// RuntimeTUI identifies the herdr-tui (herdr 0.9.5+) runtime.
	RuntimeTUI = "herdr-tui"
	// RuntimeCore identifies the herdr-core (hc 0.1.23+) runtime.
	RuntimeCore = "herdr-core"
	// MaxIdentifierBytes is the hard 128-character ceiling for canonical session, workspace, tab, and pane IDs.
	MaxIdentifierBytes = 128
)

var (
	// ErrInvalidSessionID indicates a syntactically invalid canonical session_id.
	ErrInvalidSessionID = errors.New("invalid session_id")
	// ErrInvalidWorkspaceID indicates a syntactically invalid canonical workspace_id.
	ErrInvalidWorkspaceID = errors.New("invalid workspace_id")

	canonicalIDRe   = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	simpleSegmentRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	localSubIDRe    = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,96}$`)
)

// ParsedPaneID holds the decomposed runtime, session name, and runtime-local pane address.
type ParsedPaneID struct {
	Runtime     string
	SessionName string
	LocalPaneID string
	LegacyBare  bool
}

// IsValidRuntimeFilter reports whether rt is empty or one of the two closed runtime identifiers.
func IsValidRuntimeFilter(rt string) bool {
	return rt == "" || rt == RuntimeTUI || rt == RuntimeCore
}

func runtimePrefix(runtime string) (string, bool) {
	switch runtime {
	case RuntimeTUI:
		return "tui", true
	case RuntimeCore:
		return "core", true
	default:
		return "", false
	}
}

func prefixToRuntime(prefix string) (string, bool) {
	switch prefix {
	case "tui":
		return RuntimeTUI, true
	case "core":
		return RuntimeCore, true
	default:
		return "", false
	}
}

// IsValidSimpleSegment reports whether seg is a safe non-empty identifier segment without ':' or '/' and not starting with '-'.
func IsValidSimpleSegment(seg string) bool {
	return seg != "" && !strings.HasPrefix(seg, "-") && simpleSegmentRe.MatchString(seg)
}

// IsValidLocalSubID reports whether id is a safe local herdr workspace/tab/pane identifier (such as w1, w1:t1, w1:p1, t3).
func IsValidLocalSubID(id string) bool {
	if id == "" || strings.HasPrefix(id, "-") || !localSubIDRe.MatchString(id) {
		return false
	}
	for _, part := range strings.Split(id, ":") {
		if part == "" || strings.HasPrefix(part, "-") {
			return false
		}
	}
	return true
}

// ValidateLocalAddress checks a bare herdr-core terminal address (never starting with '-' or containing ':').
func ValidateLocalAddress(addr string) error {
	if !IsValidSimpleSegment(addr) {
		return fmt.Errorf("%w: %q", ErrInvalidPaneID, addr)
	}
	return nil
}

// FormatSessionID formats a canonical session identifier (tui:<session_name> or core:<session_name>).
func FormatSessionID(runtime, sessionName string) string {
	pfx, ok := runtimePrefix(runtime)
	if !ok {
		return ""
	}
	return pfx + ":" + sessionName
}

// ParseSessionID parses a canonical session_id (tui:<session_name> or core:<session_name>).
func ParseSessionID(sessionID string) (string, string, error) {
	if len(sessionID) == 0 || len(sessionID) > MaxIdentifierBytes || strings.HasPrefix(sessionID, "-") || !canonicalIDRe.MatchString(sessionID) {
		return "", "", fmt.Errorf("%w: %q", ErrInvalidSessionID, sessionID)
	}
	pfx, rest, ok := strings.Cut(sessionID, ":")
	if !ok {
		return "", "", fmt.Errorf("%w: %q", ErrInvalidSessionID, sessionID)
	}
	rt, ok := prefixToRuntime(pfx)
	if !ok || !IsValidSimpleSegment(rest) {
		return "", "", fmt.Errorf("%w: %q", ErrInvalidSessionID, sessionID)
	}
	return rt, rest, nil
}

// FormatWorkspaceID formats a canonical workspace identifier (tui:<session>:<ws_id> or core:<session>:ws_<12hex>).
func FormatWorkspaceID(runtime, sessionName, localWorkspaceID string) string {
	pfx, ok := runtimePrefix(runtime)
	if !ok {
		return ""
	}
	return pfx + ":" + sessionName + ":" + localWorkspaceID
}

// ParseWorkspaceID parses a canonical workspace_id into (runtime, sessionName, localWorkspaceID).
func ParseWorkspaceID(workspaceID string) (string, string, string, error) {
	if len(workspaceID) == 0 || len(workspaceID) > MaxIdentifierBytes || strings.HasPrefix(workspaceID, "-") || !canonicalIDRe.MatchString(workspaceID) {
		return "", "", "", fmt.Errorf("%w: %q", ErrInvalidWorkspaceID, workspaceID)
	}
	pfx, afterPfx, ok := strings.Cut(workspaceID, ":")
	if !ok {
		return "", "", "", fmt.Errorf("%w: %q", ErrInvalidWorkspaceID, workspaceID)
	}
	rt, ok := prefixToRuntime(pfx)
	if !ok {
		return "", "", "", fmt.Errorf("%w: %q", ErrInvalidWorkspaceID, workspaceID)
	}
	sessionName, localWS, ok := strings.Cut(afterPfx, ":")
	if !ok || !IsValidSimpleSegment(sessionName) || !IsValidSimpleSegment(localWS) {
		return "", "", "", fmt.Errorf("%w: %q", ErrInvalidWorkspaceID, workspaceID)
	}
	return rt, sessionName, localWS, nil
}

// FormatTabID formats a canonical herdr-tui tab identifier (tui:<session>:<local_tab_id>).
func FormatTabID(sessionName, localTabID string) string {
	return "tui:" + sessionName + ":" + localTabID
}

// FormatPaneID formats a canonical pane identifier (tui:<session>:<local_pane_id> or core:<session>:<addr>).
func FormatPaneID(runtime, sessionName, localPaneID string) string {
	pfx, ok := runtimePrefix(runtime)
	if !ok {
		return ""
	}
	return pfx + ":" + sessionName + ":" + localPaneID
}

// ParsePaneID parses a canonical tui:<session>:<pane_id>, canonical core:<session>:<addr>, or legacy bare <addr>.
func ParsePaneID(paneID string) (ParsedPaneID, error) {
	if len(paneID) == 0 || len(paneID) > MaxIdentifierBytes || strings.HasPrefix(paneID, "-") || !canonicalIDRe.MatchString(paneID) {
		return ParsedPaneID{}, fmt.Errorf("%w: %q", ErrInvalidPaneID, paneID)
	}
	pfx, afterPfx, hasColon := strings.Cut(paneID, ":")
	if !hasColon {
		if !IsValidSimpleSegment(paneID) {
			return ParsedPaneID{}, fmt.Errorf("%w: %q", ErrInvalidPaneID, paneID)
		}
		return ParsedPaneID{
			Runtime:     RuntimeCore,
			LocalPaneID: paneID,
			LegacyBare:  true,
		}, nil
	}
	rt, ok := prefixToRuntime(pfx)
	if !ok {
		return ParsedPaneID{}, fmt.Errorf("%w: %q", ErrInvalidPaneID, paneID)
	}
	sessionName, localPane, ok := strings.Cut(afterPfx, ":")
	if !ok || !IsValidSimpleSegment(sessionName) {
		return ParsedPaneID{}, fmt.Errorf("%w: %q", ErrInvalidPaneID, paneID)
	}
	switch rt {
	case RuntimeTUI:
		if !IsValidLocalSubID(localPane) {
			return ParsedPaneID{}, fmt.Errorf("%w: %q", ErrInvalidPaneID, paneID)
		}
	case RuntimeCore:
		if !IsValidSimpleSegment(localPane) {
			return ParsedPaneID{}, fmt.Errorf("%w: %q", ErrInvalidPaneID, paneID)
		}
	}
	return ParsedPaneID{
		Runtime:     rt,
		SessionName: sessionName,
		LocalPaneID: localPane,
	}, nil
}

// ValidatePaneID checks that paneID is a valid canonical or legacy bare pane identifier (<= 128 chars, never starting with '-').
func ValidatePaneID(paneID string) error {
	_, err := ParsePaneID(paneID)
	return err
}

// DeriveCoreWorkspaceLocalID computes ws_<12hex> from a canonical Git repository/worktree root or directory path.
func DeriveCoreWorkspaceLocalID(canonicalGroupPath string) string {
	sum := sha256.Sum256([]byte(canonicalGroupPath))
	return "ws_" + hex.EncodeToString(sum[:6])
}
