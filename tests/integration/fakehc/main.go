// Command fakehc is a deterministic, per-session state-file + AF_UNIX JSON-RPC 2.0 fake herdr-core (hc 0.1.23+) CLI for Airlock tests.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type statusMeta struct {
	State string `json:"state"`
	Kind  string `json:"kind,omitempty"`
	App   string `json:"app,omitempty"`
	ID    string `json:"id,omitempty"`
	Msg   string `json:"msg,omitempty"`
}

type foregroundMeta struct {
	Cwd  string   `json:"cwd,omitempty"`
	PID  int      `json:"pid,omitempty"`
	Argv []string `json:"argv,omitempty"`
}

type paneEntry struct {
	Address          string            `json:"address"`
	Name             string            `json:"name"`
	State            string            `json:"state"`
	CreatedMs        int64             `json:"created_ms"`
	Cwd              string            `json:"cwd"`
	Foreground       *foregroundMeta   `json:"foreground,omitempty"`
	Argv             []string          `json:"argv,omitempty"`
	PID              int               `json:"pid"`
	ProgramStartedMs int64             `json:"program_started_ms"`
	Turn             int               `json:"turn"`
	Reported         bool              `json:"reported"`
	Status           *statusMeta       `json:"status"`
	Labels           map[string]string `json:"labels,omitempty"`
	Scrollback       []string          `json:"scrollback,omitempty"`
}

type sentInput struct {
	Method             string   `json:"method"`
	Force              bool     `json:"force,omitempty"`
	Address            string   `json:"address"`
	Data               string   `json:"data"`
	Keys               []string `json:"keys,omitempty"`
	HadAquariumContext bool     `json:"had_aquarium_context"`
	HadHCSocket        bool     `json:"had_hc_socket"`
	HadHCTerminal      bool     `json:"had_hc_terminal"`
	HadHerdrEnv        bool     `json:"had_herdr_env"`
}

type runCall struct {
	Address            string   `json:"address"`
	Cwd                string   `json:"cwd"`
	Name               string   `json:"name"`
	Command            []string `json:"command,omitempty"`
	Background         bool     `json:"bg"`
	OutliveParent      bool     `json:"outlive_parent"`
	NoParent           bool     `json:"no_parent"`
	HadAquariumContext bool     `json:"had_aquarium_context"`
	HadHCSocket        bool     `json:"had_hc_socket"`
	HadHCTerminal      bool     `json:"had_hc_terminal"`
	HadHerdrEnv        bool     `json:"had_herdr_env"`
}

type envCheck struct {
	Args               []string `json:"args"`
	HCSession          string   `json:"hc_session"`
	HadAquariumContext bool     `json:"had_aquarium_context"`
	HadHCSocket        bool     `json:"had_hc_socket"`
	HadHCTerminal      bool     `json:"had_hc_terminal"`
	HadHerdrEnv        bool     `json:"had_herdr_env"`
}

type fakeState struct {
	Running    bool        `json:"running"`
	CoreID     string      `json:"core_id"`
	CorePID    int         `json:"core_pid"`
	Version    string      `json:"version"`
	Panes      []paneEntry `json:"panes"`
	SentInputs []sentInput `json:"sent_inputs,omitempty"`
	Runs       []runCall   `json:"runs,omitempty"`
	EnvChecks  []envCheck  `json:"env_checks,omitempty"`
	Violations []string    `json:"violations,omitempty"`
}

type envFlags struct {
	hadAquariumContext bool
	hadHCSocket        bool
	hadHCTerminal      bool
	hadHerdrEnv        bool
}

func captureEnvFlags() envFlags {
	var f envFlags
	_, f.hadAquariumContext = os.LookupEnv("AQUARIUM_CONTEXT")
	_, f.hadHCSocket = os.LookupEnv("HC_SOCKET")
	for _, kv := range os.Environ() {
		key := kv
		if idx := strings.IndexByte(kv, '='); idx >= 0 {
			key = kv[:idx]
		}
		if strings.HasPrefix(key, "HC_TERMINAL_") {
			f.hadHCTerminal = true
		}
		if strings.HasPrefix(key, "HERDR_") {
			f.hadHerdrEnv = true
		}
	}
	return f
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	// Support background dummy sleeper mode to verify airlock never kills live hc processes.
	if len(args) == 1 && args[0] == "__hold_alive__" {
		for {
			time.Sleep(1 * time.Second)
		}
	}

	// Hidden AF_UNIX JSON-RPC 2.0 session server mode.
	if len(args) == 4 && args[0] == "__serve_session__" {
		return serveSession(args[1], args[2], args[3])
	}

	if len(args) == 0 {
		_, _ = fmt.Fprintln(os.Stderr, "fakehc: missing subcommand")
		return 2
	}

	sessionName := os.Getenv("HC_SESSION")
	if sessionName == "" {
		sessionName = "default"
	}
	stateBase, statePath, sockPath, err := resolvePaths(sessionName)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "fakehc: %v\n", err)
		return 2
	}

	flags := captureEnvFlags()
	// Record invocation env scrub status when state file already exists.
	if _, statErr := os.Lstat(statePath); statErr == nil {
		_ = mutateState(statePath, func(st *fakeState) error {
			st.EnvChecks = append(st.EnvChecks, envCheck{
				Args:               append([]string(nil), args...),
				HCSession:          sessionName,
				HadAquariumContext: flags.hadAquariumContext,
				HadHCSocket:        flags.hadHCSocket,
				HadHCTerminal:      flags.hadHCTerminal,
				HadHerdrEnv:        flags.hadHerdrEnv,
			})
			return nil
		})
	}

	joined := strings.Join(args, " ")
	// Detect forbidden invasive or non-existent lifecycle commands (hc 0.1.23+ has no 'resize' CLI subcommand).
	if strings.HasPrefix(joined, "server restart") ||
		args[0] == "kill" ||
		args[0] == "rm" ||
		args[0] == "resize" {
		_ = mutateState(statePath, func(st *fakeState) error {
			st.Violations = append(st.Violations, joined)
			return nil
		})
		_, _ = fmt.Fprintf(os.Stderr, "fakehc: forbidden or unsupported command %q\n", joined)
		return 99
	}

	switch args[0] {
	case "server":
		if len(args) >= 2 && args[1] == "status" {
			st, err := readState(statePath)
			if err != nil {
				_, _ = fmt.Fprintf(os.Stderr, "fakehc: %v\n", err)
				return 1
			}
			if !st.Running {
				_, _ = fmt.Fprintln(os.Stdout, `{"running":false}`)
				return 1
			}
			live := 0
			finished := 0
			for _, p := range st.Panes {
				if p.State == "" || p.State == "live" {
					live++
				} else {
					finished++
				}
			}
			out := map[string]any{
				"core": map[string]any{
					"id": st.CoreID,
				},
				"pid":      st.CorePID,
				"version":  st.Version,
				"live":     live,
				"finished": finished,
			}
			_ = json.NewEncoder(os.Stdout).Encode(out)
			return 0
		}

		if len(args) >= 2 && args[1] == "start" {
			return handleServerStart(sessionName, stateBase, statePath, sockPath, args, flags)
		}

		if len(args) >= 2 && args[1] == "stop" {
			return handleServerStop(statePath, sockPath)
		}

	case "ls":
		st, err := readState(statePath)
		if err != nil || !st.Running {
			return 1
		}
		// Emulate hc 0.1.23: hc ls returns {"hidden_finished":0,"terminals":[...]} omitting detail fields present on hc get.
		listed := make([]paneEntry, len(st.Panes))
		copy(listed, st.Panes)
		for i := range listed {
			listed[i].Foreground = nil
			listed[i].CreatedMs = 0
			listed[i].PID = 0
			listed[i].ProgramStartedMs = 0
			listed[i].Labels = nil
			listed[i].Status = nil
		}
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
			"hidden_finished": 0,
			"terminals":       listed,
		})
		return 0

	case "get":
		var addr string
		for _, a := range args[1:] {
			if !strings.HasPrefix(a, "-") && addr == "" {
				addr = a
			}
		}
		st, err := readState(statePath)
		if err != nil || !st.Running {
			return 1
		}
		for _, p := range st.Panes {
			if p.Address == addr {
				_ = json.NewEncoder(os.Stdout).Encode(p)
				return 0
			}
		}
		_, _ = fmt.Fprintf(os.Stderr, "fakehc: pane %q not found\n", addr)
		return 1

	case "read":
		var addr string
		maxLines := 500
		for i := 1; i < len(args); i++ {
			a := args[i]
			if a == "--lines" && i+1 < len(args) {
				i++
				if n, err := strconv.Atoi(args[i]); err == nil && n > 0 {
					maxLines = n
				}
				continue
			}
			if !strings.HasPrefix(a, "-") && addr == "" {
				addr = a
			}
		}
		st, err := readState(statePath)
		if err != nil || !st.Running {
			return 1
		}
		for _, p := range st.Panes {
			if p.Address == addr {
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

	case "send":
		force := false
		afterDoubleDash := false
		var pos []string
		for _, a := range args[1:] {
			if !afterDoubleDash && a == "--" {
				afterDoubleDash = true
				continue
			}
			if !afterDoubleDash && a == "--force" {
				force = true
				continue
			}
			pos = append(pos, a)
		}
		if len(pos) < 2 {
			return 2
		}
		addr := pos[0]
		data := pos[1]
		err := mutateState(statePath, func(st *fakeState) error {
			if !st.Running {
				return fmt.Errorf("hc not running")
			}
			found := false
			for i := range st.Panes {
				if st.Panes[i].Address == addr {
					if st.Panes[i].Status != nil && st.Panes[i].Status.State == "blocked" && !force {
						return fmt.Errorf("pane %s is blocked; --force required on hc 0.1.23+", addr)
					}
					found = true
					st.Panes[i].Scrollback = append(st.Panes[i].Scrollback, data)
					break
				}
			}
			if !found {
				return fmt.Errorf("pane %s not found", addr)
			}
			st.SentInputs = append(st.SentInputs, sentInput{
				Method:             "send",
				Force:              force,
				Address:            addr,
				Data:               data,
				HadAquariumContext: flags.hadAquariumContext,
				HadHCSocket:        flags.hadHCSocket,
				HadHCTerminal:      flags.hadHCTerminal,
				HadHerdrEnv:        flags.hadHerdrEnv,
			})
			return nil
		})
		if err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "fakehc: %v\n", err)
			return 1
		}
		return 0

	case "keys":
		if len(args) < 3 {
			return 2
		}
		addr := args[1]
		keys := append([]string(nil), args[2:]...)
		err := mutateState(statePath, func(st *fakeState) error {
			if !st.Running {
				return fmt.Errorf("hc not running")
			}
			found := false
			for i := range st.Panes {
				if st.Panes[i].Address == addr {
					found = true
					st.Panes[i].Scrollback = append(st.Panes[i].Scrollback, "keys:"+strings.Join(keys, ","))
					break
				}
			}
			if !found {
				return fmt.Errorf("pane %s not found", addr)
			}
			st.SentInputs = append(st.SentInputs, sentInput{
				Method:             "keys",
				Address:            addr,
				Data:               strings.Join(keys, " "),
				Keys:               keys,
				HadAquariumContext: flags.hadAquariumContext,
				HadHCSocket:        flags.hadHCSocket,
				HadHCTerminal:      flags.hadHCTerminal,
				HadHerdrEnv:        flags.hadHerdrEnv,
			})
			return nil
		})
		if err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "fakehc: %v\n", err)
			return 1
		}
		return 0

	case "run":
		var (
			bg            bool
			outliveParent bool
			noParent      bool
			cwd           string
			name          string
			command       []string
		)
		for i := 1; i < len(args); i++ {
			switch args[i] {
			case "--json":
			case "--bg":
				bg = true
			case "--outlive-parent":
				outliveParent = true
			case "--no-parent":
				noParent = true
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
			case "--":
				command = append([]string(nil), args[i+1:]...)
				i = len(args)
			}
		}
		var created paneEntry
		err := mutateState(statePath, func(st *fakeState) error {
			if !st.Running {
				return fmt.Errorf("hc not running")
			}
			addr := fmt.Sprintf("t%d", len(st.Panes)+10)
			if name == "" {
				name = addr
			}
			nowMs := int64(1798000100000 + len(st.Panes)*100)
			created = paneEntry{
				Address:          addr,
				Name:             name,
				State:            "live",
				CreatedMs:        nowMs,
				Cwd:              cwd,
				Foreground:       &foregroundMeta{Cwd: cwd, PID: 3100 + len(st.Panes), Argv: command},
				Argv:             command,
				PID:              3100 + len(st.Panes),
				ProgramStartedMs: nowMs + 10,
				Turn:             1,
				Reported:         false,
				Scrollback:       []string{},
			}
			st.Panes = append(st.Panes, created)
			st.Runs = append(st.Runs, runCall{
				Address:            addr,
				Cwd:                cwd,
				Name:               name,
				Command:            command,
				Background:         bg,
				OutliveParent:      outliveParent,
				NoParent:           noParent,
				HadAquariumContext: flags.hadAquariumContext,
				HadHCSocket:        flags.hadHCSocket,
				HadHCTerminal:      flags.hadHCTerminal,
				HadHerdrEnv:        flags.hadHerdrEnv,
			})
			return nil
		})
		if err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "fakehc: %v\n", err)
			return 1
		}
		_ = json.NewEncoder(os.Stdout).Encode(created)
		return 0
	}

	_, _ = fmt.Fprintf(os.Stderr, "fakehc: unsupported args %v\n", args)
	return 2
}

func resolvePaths(sessionName string) (stateBase, statePath, sockPath string, err error) {
	xdg := os.Getenv("XDG_STATE_HOME")
	if xdg == "" || !filepath.IsAbs(xdg) {
		return "", "", "", errors.New("XDG_STATE_HOME must be set to an absolute isolated directory")
	}
	stateBase = filepath.Join(xdg, "herdr-core")
	sessDir := filepath.Join(stateBase, sessionName)
	return stateBase, filepath.Join(sessDir, "fakehc-state.json"), filepath.Join(sessDir, sessionName+".sock"), nil
}

func handleServerStart(sessionName, stateBase, statePath, sockPath string, args []string, flags envFlags) int {
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "fakehc: mkdir state dir: %v\n", err)
		return 1
	}
	if stateBase != "" {
		_ = os.Chmod(stateBase, 0o700)
	}
	_ = os.Chmod(filepath.Dir(statePath), 0o700)

	if _, err := os.Lstat(statePath); errors.Is(err, os.ErrNotExist) {
		initState := fakeState{
			Running: false,
			CoreID:  "core_" + sessionName,
			CorePID: 0,
			Version: "0.1.23",
			Panes:   []paneEntry{},
			EnvChecks: []envCheck{
				{
					Args:               append([]string(nil), args...),
					HCSession:          sessionName,
					HadAquariumContext: flags.hadAquariumContext,
					HadHCSocket:        flags.hadHCSocket,
					HadHCTerminal:      flags.hadHCTerminal,
					HadHerdrEnv:        flags.hadHerdrEnv,
				},
			},
		}
		raw, _ := json.Marshal(initState)
		if wErr := os.WriteFile(statePath, append(raw, '\n'), 0o600); wErr != nil {
			_, _ = fmt.Fprintf(os.Stderr, "fakehc: init state: %v\n", wErr)
			return 1
		}
	}

	self, err := os.Executable()
	if err != nil {
		self = os.Args[0]
	}
	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "fakehc: open devnull: %v\n", err)
		return 1
	}
	defer func() { _ = devNull.Close() }()

	cmd := exec.Command(self, "__serve_session__", sessionName, sockPath, statePath)
	cmd.Stdin = devNull
	cmd.Stdout = devNull
	cmd.Stderr = devNull
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "fakehc: spawn session server: %v\n", err)
		return 1
	}
	childPID := cmd.Process.Pid
	_ = cmd.Process.Release()

	var coreID, ver string
	if err := mutateState(statePath, func(st *fakeState) error {
		st.Running = true
		st.CorePID = childPID
		if st.CoreID == "" {
			st.CoreID = "core_" + sessionName
		}
		if st.Version == "" {
			st.Version = "0.1.23"
		}
		coreID = st.CoreID
		ver = st.Version
		return nil
	}); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "fakehc: update state: %v\n", err)
		return 1
	}

	deadline := time.Now().Add(2 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		conn, dErr := net.DialTimeout("unix", sockPath, 100*time.Millisecond)
		if dErr == nil {
			_ = conn.Close()
			ready = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !ready {
		_, _ = fmt.Fprintf(os.Stderr, "fakehc: session socket %s did not become ready\n", sockPath)
		return 1
	}

	out := map[string]any{
		"core": map[string]any{
			"id": coreID,
		},
		"pid":      childPID,
		"version":  ver,
		"live":     0,
		"finished": 0,
	}
	_ = json.NewEncoder(os.Stdout).Encode(out)
	return 0
}

func handleServerStop(statePath, sockPath string) int {
	st, err := readState(statePath)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stdout, `{"running":false}`)
		return 0
	}
	if st.CorePID > 0 && st.CorePID != os.Getpid() {
		_ = syscall.Kill(st.CorePID, syscall.SIGTERM)
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if kErr := syscall.Kill(st.CorePID, 0); errors.Is(kErr, syscall.ESRCH) {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	_ = os.Remove(sockPath)
	_ = mutateState(statePath, func(cur *fakeState) error {
		cur.Running = false
		cur.CorePID = 0
		return nil
	})
	_, _ = fmt.Fprintln(os.Stdout, `{"running":false}`)
	return 0
}

func serveSession(sessionName, sockPath, statePath string) int {
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		return 1
	}
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return 1
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return 1
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sigCh
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			return 0
		}
		go handleRPCConn(conn, sessionName, statePath)
	}
}

func handleRPCConn(conn net.Conn, sessionName, statePath string) {
	defer func() { _ = conn.Close() }()
	reader := bufio.NewReader(conn)
	for {
		line, err := reader.ReadBytes('\n')
		if err != nil {
			return
		}
		var req struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Method  string          `json:"method"`
		}
		if json.Unmarshal(line, &req) != nil {
			return
		}
		st, _ := readState(statePath)
		coreID := st.CoreID
		if coreID == "" {
			coreID = "core_" + sessionName
		}
		ver := st.Version
		if ver == "" {
			ver = "0.1.23"
		}
		var resp map[string]any
		switch req.Method {
		case "hello":
			resp = map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"generation": 1,
					"version":    ver,
				},
			}
		case "server.status":
			live := 0
			finished := 0
			for _, p := range st.Panes {
				if p.State == "finished" {
					finished++
				} else {
					live++
				}
			}
			resp = map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"core": map[string]any{
						"id":      coreID,
						"version": ver,
					},
					"pid":      os.Getpid(),
					"version":  ver,
					"live":     live,
					"finished": finished,
				},
			}
		default:
			resp = map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"error": map[string]any{
					"code":    -32601,
					"message": "method not found",
				},
			}
		}
		raw, mErr := json.Marshal(resp)
		if mErr != nil {
			return
		}
		if _, wErr := io.WriteString(conn, string(raw)+"\n"); wErr != nil {
			return
		}
	}
}

func readState(path string) (fakeState, error) {
	f, err := os.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return fakeState{}, err
	}
	defer func() { _ = f.Close() }()
	_ = unix.Flock(int(f.Fd()), unix.LOCK_SH)
	defer func() { _ = unix.Flock(int(f.Fd()), unix.LOCK_UN) }()

	var st fakeState
	if err := json.NewDecoder(f).Decode(&st); err != nil {
		return fakeState{}, err
	}
	return st, nil
}

func mutateState(path string, fn func(*fakeState) error) error {
	f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
		return err
	}
	defer func() { _ = unix.Flock(int(f.Fd()), unix.LOCK_UN) }()

	var st fakeState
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
