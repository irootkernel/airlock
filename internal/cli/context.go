package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"airlock/internal/config"
	"airlock/internal/daemon"
	"airlock/internal/herdr"
	"airlock/internal/tide"
)

func runContext(pf parsedFlags, stdout, stderr io.Writer, opts Options) int {
	if pf.contract || pf.dryRun || pf.yes || pf.all || pf.olderThanSet || pf.targetFlagSet {
		return writeUsageError(stdout, stderr, pf.jsonOut, "unsupported flags for 'airlock context'")
	}
	if len(pf.positionals) > 1 {
		return writeUsageError(stdout, stderr, pf.jsonOut, "unexpected arguments to 'airlock context'")
	}

	paths, err := config.ResolvePaths(opts.Getenv)
	if err != nil {
		return writeUsageError(stdout, stderr, pf.jsonOut, err.Error())
	}
	if err := config.ValidateSocketPathBudget(paths.SocketPath); err != nil {
		return writeUsageError(stdout, stderr, pf.jsonOut, err.Error())
	}
	if _, _, cfgErr := config.LoadEffective(paths); cfgErr != nil {
		if errors.Is(cfgErr, config.ErrInvalidConfig) || errors.Is(cfgErr, config.ErrUnsafeStatePath) {
			return writeUsageError(stdout, stderr, pf.jsonOut, cfgErr.Error())
		}
		return writeOperationalError(stdout, stderr, pf.jsonOut, "CONFIG_READ_FAILED", cfgErr.Error())
	}

	callerRefs := herdr.ParseAquariumContextEnv(opts.Getenv("AQUARIUM_CONTEXT"))

	serviceState := "stopped"
	if st, stErr := os.Lstat(paths.SocketPath); stErr == nil && st.Mode()&os.ModeSymlink == 0 && st.Mode()&os.ModeSocket != 0 && st.Mode().Perm()&0o077 == 0 {
		if opts.ProbeDaemon(paths.SocketPath).Running {
			serviceState = "running"
		}
	}

	var (
		panes          []herdr.PaneSummary
		herdrAvailable = true
		queriedDaemon  = false
	)

	if opts.HerdrRouter == nil && opts.HerdrBridge == nil && serviceState == "running" {
		if daemonPanes, avail, ok := fetchPanesFromRunningDaemon(paths.SocketPath); ok {
			panes = daemonPanes
			herdrAvailable = avail
			queriedDaemon = true
		}
	}

	if !queriedDaemon {
		router := opts.HerdrRouter
		if router == nil {
			bridge := opts.HerdrBridge
			if bridge == nil {
				bridge = herdr.NewBridge(
					herdr.NewExecClient(opts.Getenv, opts.Environ),
					herdr.NewCachedExecGitRefResolver(nil, opts.Environ),
					nil,
					opts.Now,
				)
			}
			router = herdr.NewRuntimeRouter(nil, bridge)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		listed, listErr := router.ListPanes(ctx, herdr.PaneFilter{}, nil)
		if listErr != nil {
			if errors.Is(listErr, herdr.ErrUnavailable) {
				herdrAvailable = false
				panes = []herdr.PaneSummary{}
			} else {
				return writeOperationalError(stdout, stderr, pf.jsonOut, "CONTEXT_QUERY_FAILED", listErr.Error())
			}
		} else {
			panes = listed
		}
	}

	if panes == nil {
		panes = []herdr.PaneSummary{}
	}

	if pf.jsonOut {
		out, fmtErr := tide.FormatEnvelopeSuccess(map[string]any{
			"service_state":       serviceState,
			"herdr_available":     herdrAvailable,
			"caller_context_refs": callerRefs,
			"panes":               panes,
		}, "")
		if fmtErr != nil {
			return writeOperationalError(stdout, stderr, true, "INTERNAL_ERROR", fmtErr.Error())
		}
		_, _ = io.WriteString(stdout, out)
		return 0
	}

	_, _ = fmt.Fprintf(stdout, "airlock context (service: %s, panes: %d)\n", serviceState, len(panes))
	if len(callerRefs) > 0 {
		_, _ = fmt.Fprintf(stdout, "caller_refs: %s\n", strings.Join(callerRefs, ","))
	}
	for _, p := range panes {
		refsDisplay := "none"
		if len(p.ContextRefs) > 0 {
			refsDisplay = strings.Join(p.ContextRefs, ",")
		}
		_, _ = fmt.Fprintf(stdout, "- %s [%s] %s (%s) refs=%s\n", p.PaneID, p.OSC7501.State, p.Name, p.Cwd, refsDisplay)
	}
	return 0
}

func fetchPanesFromRunningDaemon(socketPath string) ([]herdr.PaneSummary, bool, bool) {
	var env struct {
		Schema string `json:"schema"`
		OK     bool   `json:"ok"`
		Data   struct {
			Panes []herdr.PaneSummary `json:"panes"`
		} `json:"data"`
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	status, err := daemon.GetUDSJSON(context.Background(), socketPath, "/api/v1/panes", 1*time.Second, 512*1024, &env)
	if err != nil || env.Schema != "airlock.envelope/v1" {
		return nil, false, false
	}
	if env.OK {
		return env.Data.Panes, true, true
	}
	if status == 503 && env.Error.Code == "HERDR_UNAVAILABLE" {
		return []herdr.PaneSummary{}, false, true
	}
	return nil, false, false
}
