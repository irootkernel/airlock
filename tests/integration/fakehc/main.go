// Command fakehc is a deterministic, state-file-backed fake herdr-core (hc) CLI for Airlock integration and E2E tests.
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

type paneEntry struct {
	Address          string            `json:"address"`
	Name             string            `json:"name"`
	State            string            `json:"state"`
	CreatedMs        int64             `json:"created_ms"`
	Cwd              string            `json:"cwd"`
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
	Address            string `json:"address"`
	Data               string `json:"data"`
	HadAquariumContext bool   `json:"had_aquarium_context"`
}

type resizeCall struct {
	Address string `json:"address"`
	Cols    int    `json:"cols"`
	Rows    int    `json:"rows"`
}

type fakeState struct {
	Running    bool         `json:"running"`
	CoreID     string       `json:"core_id"`
	CorePID    int          `json:"core_pid"`
	Version    string       `json:"version"`
	Panes      []paneEntry  `json:"panes"`
	SentInputs []sentInput  `json:"sent_inputs,omitempty"`
	Resizes    []resizeCall `json:"resizes,omitempty"`
	Violations []string     `json:"violations,omitempty"`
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

	// Detect forbidden invasive lifecycle commands (airlock must never spawn, restart, or kill herdr/hc).
	joined := strings.Join(args, " ")
	if strings.HasPrefix(joined, "server start") || strings.HasPrefix(joined, "server stop") || strings.HasPrefix(joined, "server restart") || args[0] == "kill" {
		_ = mutateState(statePath, func(st *fakeState) error {
			st.Violations = append(st.Violations, joined)
			return nil
		})
		_, _ = fmt.Fprintf(os.Stderr, "fakehc: forbidden invasive command %q\n", joined)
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
		_ = json.NewEncoder(os.Stdout).Encode(st.Panes)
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
		if len(args) < 3 {
			return 2
		}
		addr := args[1]
		data := args[2]
		_, hadCtx := os.LookupEnv("AQUARIUM_CONTEXT")
		err := mutateState(statePath, func(st *fakeState) error {
			if !st.Running {
				return fmt.Errorf("hc not running")
			}
			found := false
			for i := range st.Panes {
				if st.Panes[i].Address == addr {
					found = true
					st.Panes[i].Scrollback = append(st.Panes[i].Scrollback, data)
					break
				}
			}
			if !found {
				return fmt.Errorf("pane %s not found", addr)
			}
			st.SentInputs = append(st.SentInputs, sentInput{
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

	case "resize":
		var addr string
		cols, rows := 80, 24
		for i := 1; i < len(args); i++ {
			switch args[i] {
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
				if !strings.HasPrefix(args[i], "-") && addr == "" {
					addr = args[i]
				}
			}
		}
		err := mutateState(statePath, func(st *fakeState) error {
			if !st.Running {
				return fmt.Errorf("hc not running")
			}
			found := false
			for _, p := range st.Panes {
				if p.Address == addr {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("pane %s not found", addr)
			}
			st.Resizes = append(st.Resizes, resizeCall{Address: addr, Cols: cols, Rows: rows})
			return nil
		})
		if err != nil {
			return 1
		}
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
