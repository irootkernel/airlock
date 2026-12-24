// Command fakeherdr is a deterministic, state-file-backed fake herdr-tui (0.9.5+, protocol 22) CLI for Airlock integration and E2E tests.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type worktreeEntry struct {
	RepoRoot         string `json:"repo_root"`
	CheckoutPath     string `json:"checkout_path"`
	GitCommonDir     string `json:"git_common_dir,omitempty"`
	IsLinkedWorktree bool   `json:"is_linked_worktree,omitempty"`
	Branch           string `json:"branch,omitempty"`
}

type workspaceEntry struct {
	ID       string         `json:"id"`
	Name     string         `json:"name"`
	Cwd      string         `json:"cwd,omitempty"`
	Worktree *worktreeEntry `json:"worktree,omitempty"`
}

type tabEntry struct {
	ID          string   `json:"id"`
	WorkspaceID string   `json:"workspace_id"`
	Name        string   `json:"name"`
	Focused     bool     `json:"focused"`
	PaneIDs     []string `json:"pane_ids,omitempty"`
}

type paneEntry struct {
	ID              string            `json:"id"`
	WorkspaceID     string            `json:"workspace_id"`
	TabID           string            `json:"tab_id"`
	Name            string            `json:"name"`
	Cwd             string            `json:"cwd"`
	ForegroundCwd   string            `json:"foreground_cwd,omitempty"`
	State           string            `json:"state,omitempty"`
	Agent           string            `json:"agent,omitempty"`
	AgentStatus     any               `json:"agent_status,omitempty"`
	AgentSessionKey string            `json:"agent_session_key,omitempty"`
	ContextRefs     []string          `json:"context_refs,omitempty"`
	Labels          map[string]string `json:"labels,omitempty"`
	Scrollback      []string          `json:"scrollback,omitempty"`
}

type agentEntry struct {
	PaneID          string `json:"pane_id"`
	Agent           string `json:"agent,omitempty"`
	Status          any    `json:"status,omitempty"`
	Kind            string `json:"kind,omitempty"`
	ID              string `json:"id,omitempty"`
	Msg             string `json:"msg,omitempty"`
	AgentSessionKey string `json:"agent_session_key,omitempty"`
}

type sessionEntry struct {
	Name              string           `json:"name"`
	Running           bool             `json:"running"`
	PID               int              `json:"pid"`
	Version           string           `json:"version"`
	Protocol          int              `json:"protocol"`
	ResizeUnsupported bool             `json:"resize_unsupported,omitempty"`
	Workspaces        []workspaceEntry `json:"workspaces"`
	Tabs              []tabEntry       `json:"tabs"`
	Panes             []paneEntry      `json:"panes"`
	Agents            []agentEntry     `json:"agents,omitempty"`
}

type tuiInputRecord struct {
	Session            string   `json:"session"`
	PaneID             string   `json:"pane_id"`
	Method             string   `json:"method"` // "send-text" | "send-keys"
	Text               string   `json:"text,omitempty"`
	Keys               []string `json:"keys,omitempty"`
	HadAquariumContext bool     `json:"had_aquarium_context"`
}

type tuiResizeRecord struct {
	Session  string `json:"session"`
	PaneID   string `json:"pane_id"`
	Takeover bool   `json:"takeover"`
	Cols     int    `json:"cols"`
	Rows     int    `json:"rows"`
}

type tuiCreateRecord struct {
	Session            string   `json:"session"`
	Kind               string   `json:"kind"` // "pane-split" | "tab-create" | "workspace-create"
	Direction          string   `json:"direction,omitempty"`
	Target             string   `json:"target,omitempty"`
	NoFocus            bool     `json:"no_focus"`
	Cwd                string   `json:"cwd"`
	Name               string   `json:"name,omitempty"`
	Command            []string `json:"command,omitempty"`
	CreatedPaneID      string   `json:"created_pane_id"`
	HadAquariumContext bool     `json:"had_aquarium_context"`
}

type fakeHerdrState struct {
	Sessions   []sessionEntry    `json:"sessions"`
	SentInputs []tuiInputRecord  `json:"sent_inputs,omitempty"`
	Resizes    []tuiResizeRecord `json:"resizes,omitempty"`
	Creates    []tuiCreateRecord `json:"creates,omitempty"`
	Violations []string          `json:"violations,omitempty"`
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 1 && args[0] == "__hold_alive__" {
		for {
			time.Sleep(1 * time.Second)
		}
	}

	statePath := os.Getenv("FAKE_HERDR_STATE_FILE")
	if statePath == "" {
		_, _ = fmt.Fprintln(os.Stderr, "fakeherdr: FAKE_HERDR_STATE_FILE is not set")
		return 2
	}

	var sessionName string
	i := 0
	for i < len(args) {
		if args[i] == "--session" && i+1 < len(args) {
			sessionName = args[i+1]
			i += 2
			continue
		}
		if strings.HasPrefix(args[i], "--session=") {
			sessionName = strings.TrimPrefix(args[i], "--session=")
			i++
			continue
		}
		break
	}
	sub := args[i:]
	if len(sub) == 0 {
		_, _ = fmt.Fprintln(os.Stderr, "fakeherdr: missing subcommand")
		return 2
	}

	if isInvasive(sub) {
		joined := strings.Join(args, " ")
		_ = mutateState(statePath, func(st *fakeHerdrState) error {
			st.Violations = append(st.Violations, joined)
			return nil
		})
		_, _ = fmt.Fprintf(os.Stderr, "fakeherdr: forbidden invasive command %q\n", joined)
		return 99
	}

	switch sub[0] {
	case "session":
		if len(sub) >= 2 && sub[1] == "list" {
			st, err := readState(statePath)
			if err != nil {
				return 1
			}
			list := make([]map[string]any, 0, len(st.Sessions))
			for _, s := range st.Sessions {
				ver := s.Version
				if ver == "" {
					ver = "0.9.5"
				}
				proto := s.Protocol
				if proto == 0 {
					proto = 22
				}
				list = append(list, map[string]any{
					"name":     s.Name,
					"running":  s.Running,
					"pid":      s.PID,
					"version":  ver,
					"protocol": proto,
				})
			}
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"sessions": list})
			return 0
		}

	case "status":
		if len(sub) >= 2 && sub[1] == "server" {
			st, err := readState(statePath)
			if err != nil {
				return 1
			}
			sess := findSession(st.Sessions, sessionName)
			if sess == nil || !sess.Running {
				_, _ = fmt.Fprintln(os.Stdout, `{"running":false}`)
				return 1
			}
			ver := sess.Version
			if ver == "" {
				ver = "0.9.5"
			}
			proto := sess.Protocol
			if proto == 0 {
				proto = 22
			}
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
				"running":  true,
				"session":  sess.Name,
				"pid":      sess.PID,
				"version":  ver,
				"protocol": proto,
			})
			return 0
		}

	case "api":
		if len(sub) >= 2 && sub[1] == "snapshot" {
			st, err := readState(statePath)
			if err != nil {
				return 1
			}
			sess := findSession(st.Sessions, sessionName)
			if sess == nil || !sess.Running {
				return 1
			}
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
				"workspaces": sess.Workspaces,
				"tabs":       sess.Tabs,
				"panes":      sess.Panes,
				"agents":     sess.Agents,
			})
			return 0
		}

	case "pane":
		if len(sub) < 2 {
			return 2
		}
		switch sub[1] {
		case "read":
			return handlePaneRead(statePath, sessionName, sub[2:])
		case "send-text":
			return handlePaneSendText(statePath, sessionName, sub[2:])
		case "send-keys":
			return handlePaneSendKeys(statePath, sessionName, sub[2:])
		case "split":
			return handlePaneSplit(statePath, sessionName, sub[2:])
		}

	case "tab":
		if len(sub) >= 2 && sub[1] == "create" {
			return handleTabCreate(statePath, sessionName, sub[2:])
		}

	case "workspace":
		if len(sub) >= 2 && sub[1] == "create" {
			return handleWorkspaceCreate(statePath, sessionName, sub[2:])
		}

	case "terminal":
		if len(sub) >= 3 && sub[1] == "session" && sub[2] == "control" {
			return handleTerminalControl(statePath, sessionName, sub[3:])
		}
	}

	_, _ = fmt.Fprintf(os.Stderr, "fakeherdr: unsupported args %v\n", args)
	return 2
}

func isInvasive(sub []string) bool {
	switch sub[0] {
	case "kill", "close", "stop", "delete":
		return true
	case "server":
		return len(sub) < 2 || sub[1] != "status"
	case "session":
		if len(sub) >= 2 {
			switch sub[1] {
			case "stop", "delete", "kill", "close", "start", "new", "create":
				return true
			}
		}
	case "workspace", "tab", "pane":
		if len(sub) >= 2 {
			switch sub[1] {
			case "close", "delete", "kill", "rm":
				return true
			}
		}
	}
	return false
}

func findSession(sessions []sessionEntry, name string) *sessionEntry {
	for i := range sessions {
		if sessions[i].Name == name {
			return &sessions[i]
		}
	}
	return nil
}

func handlePaneRead(statePath, sessionName string, args []string) int {
	var paneID, source string
	maxLines := 500
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--source":
			if i+1 < len(args) {
				i++
				source = args[i]
			}
		case "--lines":
			if i+1 < len(args) {
				i++
				if n, err := strconv.Atoi(args[i]); err == nil && n > 0 {
					maxLines = n
				}
			}
		default:
			if !strings.HasPrefix(args[i], "-") && paneID == "" {
				paneID = args[i]
			}
		}
	}
	if source != "recent-unwrapped" {
		_, _ = fmt.Fprintf(os.Stderr, "fakeherdr: expected --source recent-unwrapped, got %q\n", source)
		return 2
	}
	st, err := readState(statePath)
	if err != nil {
		return 1
	}
	sess := findSession(st.Sessions, sessionName)
	if sess == nil || !sess.Running {
		return 1
	}
	for _, p := range sess.Panes {
		if p.ID == paneID {
			lines := p.Scrollback
			if len(lines) > maxLines {
				lines = lines[len(lines)-maxLines:]
			}
			for _, l := range lines {
				_, _ = fmt.Fprintln(os.Stdout, l)
			}
			return 0
		}
	}
	return 1
}

func handlePaneSendText(statePath, sessionName string, args []string) int {
	var pos []string
	afterDash := false
	for _, a := range args {
		if !afterDash && a == "--" {
			afterDash = true
			continue
		}
		pos = append(pos, a)
	}
	if len(pos) < 2 {
		return 2
	}
	paneID, text := pos[0], pos[1]
	_, hadCtx := os.LookupEnv("AQUARIUM_CONTEXT")
	err := mutateState(statePath, func(st *fakeHerdrState) error {
		sess := findSession(st.Sessions, sessionName)
		if sess == nil || !sess.Running {
			return fmt.Errorf("session %s not running", sessionName)
		}
		for i := range sess.Panes {
			if sess.Panes[i].ID == paneID {
				sess.Panes[i].Scrollback = append(sess.Panes[i].Scrollback, "text:"+text)
				st.SentInputs = append(st.SentInputs, tuiInputRecord{
					Session:            sessionName,
					PaneID:             paneID,
					Method:             "send-text",
					Text:               text,
					HadAquariumContext: hadCtx,
				})
				return nil
			}
		}
		return fmt.Errorf("pane %s not found", paneID)
	})
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "fakeherdr: %v\n", err)
		return 1
	}
	return 0
}

func handlePaneSendKeys(statePath, sessionName string, args []string) int {
	if len(args) < 2 {
		return 2
	}
	paneID := args[0]
	keys := append([]string(nil), args[1:]...)
	_, hadCtx := os.LookupEnv("AQUARIUM_CONTEXT")
	err := mutateState(statePath, func(st *fakeHerdrState) error {
		sess := findSession(st.Sessions, sessionName)
		if sess == nil || !sess.Running {
			return fmt.Errorf("session %s not running", sessionName)
		}
		for i := range sess.Panes {
			if sess.Panes[i].ID == paneID {
				sess.Panes[i].Scrollback = append(sess.Panes[i].Scrollback, "keys:"+strings.Join(keys, ","))
				st.SentInputs = append(st.SentInputs, tuiInputRecord{
					Session:            sessionName,
					PaneID:             paneID,
					Method:             "send-keys",
					Keys:               keys,
					HadAquariumContext: hadCtx,
				})
				return nil
			}
		}
		return fmt.Errorf("pane %s not found", paneID)
	})
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "fakeherdr: %v\n", err)
		return 1
	}
	return 0
}

func handleTerminalControl(statePath, sessionName string, args []string) int {
	var (
		takeover bool
		cols     int
		rows     int
		paneID   string
	)
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--takeover":
			takeover = true
		case "--cols":
			if i+1 < len(args) {
				i++
				cols, _ = strconv.Atoi(args[i])
			}
		case "--rows":
			if i+1 < len(args) {
				i++
				rows, _ = strconv.Atoi(args[i])
			}
		default:
			if !strings.HasPrefix(args[i], "-") && paneID == "" {
				paneID = args[i]
			}
		}
	}
	err := mutateState(statePath, func(st *fakeHerdrState) error {
		sess := findSession(st.Sessions, sessionName)
		if sess == nil || !sess.Running {
			return fmt.Errorf("session %s not running", sessionName)
		}
		if sess.ResizeUnsupported {
			return fmt.Errorf("split geometry constrains resize")
		}
		for _, p := range sess.Panes {
			if p.ID == paneID {
				st.Resizes = append(st.Resizes, tuiResizeRecord{
					Session:  sessionName,
					PaneID:   paneID,
					Takeover: takeover,
					Cols:     cols,
					Rows:     rows,
				})
				return nil
			}
		}
		return fmt.Errorf("pane %s not found", paneID)
	})
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "fakeherdr: %v\n", err)
		return 1
	}
	return 0
}

func parseCreateFlags(args []string) (positional string, direction string, workspace string, noFocus bool, cwd string, name string, cmd []string) {
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--direction":
			if i+1 < len(args) {
				i++
				direction = args[i]
			}
		case "--workspace":
			if i+1 < len(args) {
				i++
				workspace = args[i]
			}
		case "--no-focus":
			noFocus = true
		case "--cwd":
			if i+1 < len(args) {
				i++
				cwd = args[i]
			}
		case "--name":
			if i+1 < len(args) {
				i++
				name = args[i]
			}
		case "--json":
		case "--":
			cmd = append([]string(nil), args[i+1:]...)
			return
		default:
			if !strings.HasPrefix(args[i], "-") && positional == "" {
				positional = args[i]
			}
		}
	}
	return
}

func handlePaneSplit(statePath, sessionName string, args []string) int {
	targetPane, direction, _, noFocus, cwd, name, cmd := parseCreateFlags(args)
	_, hadCtx := os.LookupEnv("AQUARIUM_CONTEXT")
	var newPaneID string
	err := mutateState(statePath, func(st *fakeHerdrState) error {
		sess := findSession(st.Sessions, sessionName)
		if sess == nil || !sess.Running {
			return fmt.Errorf("session %s not running", sessionName)
		}
		var base *paneEntry
		for i := range sess.Panes {
			if sess.Panes[i].ID == targetPane {
				base = &sess.Panes[i]
				break
			}
		}
		if base == nil {
			return fmt.Errorf("pane %s not found", targetPane)
		}
		wsID := base.WorkspaceID
		newPaneID = fmt.Sprintf("%s:p%d", wsID, len(sess.Panes)+1)
		pName := name
		if pName == "" {
			pName = newPaneID
		}
		sess.Panes = append(sess.Panes, paneEntry{
			ID:            newPaneID,
			WorkspaceID:   wsID,
			TabID:         base.TabID,
			Name:          pName,
			Cwd:           cwd,
			ForegroundCwd: cwd,
			State:         "live",
		})
		for i := range sess.Tabs {
			if sess.Tabs[i].ID == base.TabID {
				sess.Tabs[i].PaneIDs = append(sess.Tabs[i].PaneIDs, newPaneID)
				break
			}
		}
		st.Creates = append(st.Creates, tuiCreateRecord{
			Session:            sessionName,
			Kind:               "pane-split",
			Direction:          direction,
			Target:             targetPane,
			NoFocus:            noFocus,
			Cwd:                cwd,
			Name:               name,
			Command:            cmd,
			CreatedPaneID:      newPaneID,
			HadAquariumContext: hadCtx,
		})
		return nil
	})
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "fakeherdr: %v\n", err)
		return 1
	}
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"pane_id": newPaneID})
	return 0
}

func handleTabCreate(statePath, sessionName string, args []string) int {
	_, _, wsID, noFocus, cwd, name, cmd := parseCreateFlags(args)
	_, hadCtx := os.LookupEnv("AQUARIUM_CONTEXT")
	var newPaneID string
	err := mutateState(statePath, func(st *fakeHerdrState) error {
		sess := findSession(st.Sessions, sessionName)
		if sess == nil || !sess.Running {
			return fmt.Errorf("session %s not running", sessionName)
		}
		newTabID := fmt.Sprintf("%s:t%d", wsID, len(sess.Tabs)+1)
		newPaneID = fmt.Sprintf("%s:p%d", wsID, len(sess.Panes)+1)
		tName := name
		if tName == "" {
			tName = newTabID
		}
		sess.Tabs = append(sess.Tabs, tabEntry{
			ID:          newTabID,
			WorkspaceID: wsID,
			Name:        tName,
			Focused:     !noFocus,
			PaneIDs:     []string{newPaneID},
		})
		sess.Panes = append(sess.Panes, paneEntry{
			ID:            newPaneID,
			WorkspaceID:   wsID,
			TabID:         newTabID,
			Name:          tName,
			Cwd:           cwd,
			ForegroundCwd: cwd,
			State:         "live",
		})
		st.Creates = append(st.Creates, tuiCreateRecord{
			Session:            sessionName,
			Kind:               "tab-create",
			Target:             wsID,
			NoFocus:            noFocus,
			Cwd:                cwd,
			Name:               name,
			Command:            cmd,
			CreatedPaneID:      newPaneID,
			HadAquariumContext: hadCtx,
		})
		return nil
	})
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "fakeherdr: %v\n", err)
		return 1
	}
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"pane_id": newPaneID})
	return 0
}

func handleWorkspaceCreate(statePath, sessionName string, args []string) int {
	_, _, _, noFocus, cwd, name, cmd := parseCreateFlags(args)
	_, hadCtx := os.LookupEnv("AQUARIUM_CONTEXT")
	var newPaneID string
	err := mutateState(statePath, func(st *fakeHerdrState) error {
		sess := findSession(st.Sessions, sessionName)
		if sess == nil || !sess.Running {
			return fmt.Errorf("session %s not running", sessionName)
		}
		wsID := fmt.Sprintf("w%d", len(sess.Workspaces)+1)
		tabID := wsID + ":t1"
		newPaneID = wsID + ":p1"
		wsName := name
		if wsName == "" {
			wsName = filepath.Base(cwd)
		}
		sess.Workspaces = append(sess.Workspaces, workspaceEntry{
			ID:   wsID,
			Name: wsName,
			Cwd:  cwd,
		})
		sess.Tabs = append(sess.Tabs, tabEntry{
			ID:          tabID,
			WorkspaceID: wsID,
			Name:        "main",
			Focused:     !noFocus,
			PaneIDs:     []string{newPaneID},
		})
		sess.Panes = append(sess.Panes, paneEntry{
			ID:            newPaneID,
			WorkspaceID:   wsID,
			TabID:         tabID,
			Name:          wsName,
			Cwd:           cwd,
			ForegroundCwd: cwd,
			State:         "live",
		})
		st.Creates = append(st.Creates, tuiCreateRecord{
			Session:            sessionName,
			Kind:               "workspace-create",
			NoFocus:            noFocus,
			Cwd:                cwd,
			Name:               name,
			Command:            cmd,
			CreatedPaneID:      newPaneID,
			HadAquariumContext: hadCtx,
		})
		return nil
	})
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "fakeherdr: %v\n", err)
		return 1
	}
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"pane_id": newPaneID})
	return 0
}

func readState(path string) (fakeHerdrState, error) {
	f, err := os.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return fakeHerdrState{}, err
	}
	defer func() { _ = f.Close() }()
	_ = unix.Flock(int(f.Fd()), unix.LOCK_SH)
	defer func() { _ = unix.Flock(int(f.Fd()), unix.LOCK_UN) }()

	var st fakeHerdrState
	if err := json.NewDecoder(f).Decode(&st); err != nil {
		return fakeHerdrState{}, err
	}
	return st, nil
}

func mutateState(path string, fn func(*fakeHerdrState) error) error {
	f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
		return err
	}
	defer func() { _ = unix.Flock(int(f.Fd()), unix.LOCK_UN) }()

	var st fakeHerdrState
	if err := json.NewDecoder(f).Decode(&st); err != nil {
		return err
	}
	if err := fn(&st); err != nil {
		return err
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := f.Truncate(0); err != nil {
		return err
	}
	if _, err := f.Seek(0, 0); err != nil {
		return err
	}
	_, err = f.Write(append(raw, '\n'))
	return err
}
