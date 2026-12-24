// Command fakehc is a deterministic, state-file-backed fake herdr-core (hc 0.1.23+) CLI for Airlock integration and E2E tests.
package main

import (
	"encoding/json"
	"fmt"
	"os"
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
}

type fakeState struct {
	Running    bool        `json:"running"`
	CoreID     string      `json:"core_id"`
	CorePID    int         `json:"core_pid"`
	Version    string      `json:"version"`
	Panes      []paneEntry `json:"panes"`
	SentInputs []sentInput `json:"sent_inputs,omitempty"`
	Runs       []runCall   `json:"runs,omitempty"`
	Violations []string    `json:"violations,omitempty"`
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

	statePath := os.Getenv("FAKE_HC_STATE_FILE")
	if statePath == "" {
		_, _ = fmt.Fprintln(os.Stderr, "fakehc: FAKE_HC_STATE_FILE is not set")
		return 2
	}

	if len(args) == 0 {
		_, _ = fmt.Fprintln(os.Stderr, "fakehc: missing subcommand")
		return 2
	}

	// Detect forbidden invasive or non-existent lifecycle commands (hc 0.1.23+ has no 'resize' CLI subcommand).
	joined := strings.Join(args, " ")
	if strings.HasPrefix(joined, "server start") ||
		strings.HasPrefix(joined, "server stop") ||
		strings.HasPrefix(joined, "server restart") ||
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
			out := map[string]any{
				"running": true,
				"core": map[string]any{
					"id":      st.CoreID,
					"pid":     st.CorePID,
					"version": st.Version,
				},
			}
			_ = json.NewEncoder(os.Stdout).Encode(out)
			return 0
		}

	case "ls":
		st, err := readState(statePath)
		if err != nil || !st.Running {
			return 1
		}
		// Emulate hc 0.1.23: hc ls omits foreground metadata while hc get includes foreground.cwd.
		listed := make([]paneEntry, len(st.Panes))
		copy(listed, st.Panes)
		for i := range listed {
			listed[i].Foreground = nil
		}
		_ = json.NewEncoder(os.Stdout).Encode(listed)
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
		_, hadCtx := os.LookupEnv("AQUARIUM_CONTEXT")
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
				HadAquariumContext: hadCtx,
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
		_, hadCtx := os.LookupEnv("AQUARIUM_CONTEXT")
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
				HadAquariumContext: hadCtx,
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
		_, hadCtx := os.LookupEnv("AQUARIUM_CONTEXT")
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
				HadAquariumContext: hadCtx,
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
