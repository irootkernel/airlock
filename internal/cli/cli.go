// Package cli implements TIDE-CLI argument parsing, daemon subcommand routing, and output rendering for airlock.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"airlock/internal/config"
	"airlock/internal/daemon"
	"airlock/internal/herdr"
	"airlock/internal/tide"
	"airlock/internal/uds"
)

// Version is the semantic version reported by airlock version surfaces (bare SemVer without leading 'v').
const Version = "0.1.0"

// DaemonProbeResult describes a non-mutating read-only liveness check of the local UDS daemon.
type DaemonProbeResult struct {
	Running    bool
	InstanceID string
}

// Options configures injectable dependencies for in-memory CLI unit testing (AQTEST-004) and UDS server composition.
type Options struct {
	Getenv        func(string) string
	Environ       func() []string
	LookPath      func(string) (string, error)
	ProbeDaemon   func(socketPath string) DaemonProbeResult
	BuildUDS      daemon.HandlerBuilder
	HerdrRouter   *herdr.RuntimeRouter
	HerdrBridge   *herdr.Bridge
	Now           func() time.Time
	DaemonContext context.Context
}

func defaultOptions() Options {
	return Options{
		Getenv:   os.Getenv,
		Environ:  os.Environ,
		LookPath: exec.LookPath,
		ProbeDaemon: func(socketPath string) DaemonProbeResult {
			ok, id := daemon.ProbeDescribeUDS(socketPath, 500*time.Millisecond)
			return DaemonProbeResult{Running: ok, InstanceID: id}
		},
		Now:           time.Now,
		DaemonContext: context.Background(),
	}
}

type parsedFlags struct {
	jsonOut       bool
	contract      bool
	dryRun        bool
	yes           bool
	all           bool
	help          bool
	versionFlag   bool
	olderThan     string
	olderThanSet  bool
	targetFlagSet bool
	positionals   []string
}

// Run executes an airlock CLI invocation against process defaults and returns a TIDE-CLI exit code (0, 1, or 2).
func Run(args []string, stdout, stderr io.Writer) int {
	return RunWithOptions(args, stdout, stderr, defaultOptions())
}

// RunWithOptions executes an airlock CLI invocation using injected environment and probe dependencies.
func RunWithOptions(args []string, stdout, stderr io.Writer, opts Options) int {
	if opts.Getenv == nil {
		opts.Getenv = os.Getenv
	}
	if opts.Environ == nil {
		opts.Environ = os.Environ
	}
	if opts.LookPath == nil {
		opts.LookPath = exec.LookPath
	}
	if opts.ProbeDaemon == nil {
		opts.ProbeDaemon = func(socketPath string) DaemonProbeResult {
			ok, id := daemon.ProbeDescribeUDS(socketPath, 500*time.Millisecond)
			return DaemonProbeResult{Running: ok, InstanceID: id}
		}
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.DaemonContext == nil {
		opts.DaemonContext = context.Background()
	}
	if opts.BuildUDS == nil {
		opts.BuildUDS = uds.NewDaemonRouterHandlerBuilder(Version, opts.Getenv, opts.Environ, nil, opts.HerdrRouter, opts.HerdrBridge)
	}

	wantJSONErr := rawArgsWantJSON(args)
	pf, parseErr := parseArgs(args)
	if parseErr != nil {
		return writeUsageError(stdout, stderr, wantJSONErr, parseErr.Error())
	}

	if len(args) == 0 {
		writeHelp(stdout, "")
		return 0
	}

	if pf.versionFlag {
		if len(pf.positionals) > 0 {
			return writeUsageError(stdout, stderr, pf.jsonOut, "unexpected arguments with --version")
		}
		return runVersion(pf, stdout, stderr)
	}

	if pf.help {
		topic := ""
		if len(pf.positionals) > 0 {
			if pf.positionals[0] == "help" {
				if len(pf.positionals) > 2 {
					return writeUsageError(stdout, stderr, pf.jsonOut, "too many arguments to help")
				}
				if len(pf.positionals) == 2 {
					topic = pf.positionals[1]
				}
			} else if len(pf.positionals) <= 2 {
				topic = pf.positionals[0]
			} else {
				return writeUsageError(stdout, stderr, pf.jsonOut, "too many arguments with --help")
			}
		}
		if topic != "" && !isKnownHelpTopic(topic) {
			return writeUsageError(stdout, stderr, pf.jsonOut, fmt.Sprintf("unknown help topic %q", topic))
		}
		writeHelp(stdout, topic)
		return 0
	}

	if len(pf.positionals) == 0 {
		return writeUsageError(stdout, stderr, pf.jsonOut, "missing subcommand")
	}

	subcmd := pf.positionals[0]
	switch subcmd {
	case "help":
		if pf.contract || pf.dryRun || pf.yes || pf.all || pf.olderThanSet || pf.targetFlagSet {
			return writeUsageError(stdout, stderr, pf.jsonOut, "unsupported flags for help")
		}
		if len(pf.positionals) > 2 {
			return writeUsageError(stdout, stderr, pf.jsonOut, "usage: airlock help [command]")
		}
		topic := ""
		if len(pf.positionals) == 2 {
			topic = pf.positionals[1]
			if !isKnownHelpTopic(topic) {
				return writeUsageError(stdout, stderr, pf.jsonOut, fmt.Sprintf("unknown help topic %q", topic))
			}
		}
		writeHelp(stdout, topic)
		return 0
	case "version":
		if len(pf.positionals) > 1 {
			return writeUsageError(stdout, stderr, pf.jsonOut, "unexpected arguments to 'airlock version'")
		}
		return runVersion(pf, stdout, stderr)
	case "doctor":
		return runDoctor(pf, stdout, stderr, opts)
	case "config":
		return runConfig(pf, stdout, stderr, opts)
	case "daemon":
		return runDaemon(pf, stdout, stderr, opts)
	case "context":
		return runContext(pf, stdout, stderr, opts)
	case "clean":
		return runClean(pf, stdout, stderr, opts)
	default:
		return writeUsageError(stdout, stderr, pf.jsonOut, fmt.Sprintf("unknown subcommand %q", subcmd))
	}
}

func rawArgsWantJSON(args []string) bool {
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "--json" {
			return true
		}
	}
	return false
}

func parseArgs(args []string) (parsedFlags, error) {
	var pf parsedFlags
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			pf.positionals = append(pf.positionals, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			pf.positionals = append(pf.positionals, tok)
			continue
		}

		switch {
		case tok == "--json":
			pf.jsonOut = true
		case tok == "--contract":
			pf.contract = true
		case tok == "--dry-run":
			pf.dryRun = true
		case tok == "--yes":
			pf.yes = true
		case tok == "--all":
			pf.all = true
		case tok == "-h" || tok == "--help":
			pf.help = true
		case tok == "--version":
			pf.versionFlag = true
		case tok == "--older-than":
			if i+1 >= len(args) {
				return pf, errors.New("flag --older-than requires a <Nd> value")
			}
			if pf.olderThanSet {
				return pf, errors.New("duplicate --older-than flag")
			}
			i++
			pf.olderThan = args[i]
			pf.olderThanSet = true
		case strings.HasPrefix(tok, "--older-than="):
			if pf.olderThanSet {
				return pf, errors.New("duplicate --older-than flag")
			}
			pf.olderThan = strings.TrimPrefix(tok, "--older-than=")
			pf.olderThanSet = true
		case tok == "-C" || tok == "--target":
			pf.targetFlagSet = true
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				i++
			}
		case strings.HasPrefix(tok, "--target=") || (strings.HasPrefix(tok, "-C") && len(tok) > 2):
			pf.targetFlagSet = true
		default:
			return pf, fmt.Errorf("unknown flag %q", tok)
		}
	}
	return pf, nil
}

func writeUsageError(stdout, stderr io.Writer, jsonOut bool, msg string) int {
	if jsonOut {
		_, _ = io.WriteString(stdout, tide.FormatError(Version, tide.ErrCodeInvalidUsage, msg, false))
		return 2
	}
	_, _ = fmt.Fprintf(stderr, "airlock: %s\n", msg)
	return 2
}

func writeOperationalError(stdout, stderr io.Writer, jsonOut bool, code, msg string) int {
	if jsonOut {
		_, _ = io.WriteString(stdout, tide.FormatEnvelopeError(code, msg, false, ""))
		return 1
	}
	_, _ = fmt.Fprintf(stderr, "airlock: %s\n", msg)
	return 1
}

func isKnownHelpTopic(topic string) bool {
	switch topic {
	case "version", "doctor", "config", "daemon", "context", "clean", "help":
		return true
	default:
		return false
	}
}

func writeHelp(stdout io.Writer, topic string) {
	switch topic {
	case "version":
		_, _ = fmt.Fprintf(stdout, "Usage: airlock version [--json | --contract --json]\n")
	case "doctor":
		_, _ = fmt.Fprintf(stdout, "Usage: airlock doctor [--json | --contract --json]\n")
	case "config":
		_, _ = fmt.Fprintf(stdout, "Usage: airlock config <show | init | reset [--yes | --dry-run]> [--json]\n")
	case "daemon":
		_, _ = fmt.Fprintf(stdout, "Usage: airlock daemon <run | start | stop | restart | status> [--json]\n")
	case "context":
		_, _ = fmt.Fprintf(stdout, "Usage: airlock context [--json]\n")
	case "clean":
		_, _ = fmt.Fprintf(stdout, "Usage: airlock clean (--older-than <Nd> | --all) [--dry-run] [--json]\n")
	default:
		_, _ = fmt.Fprintf(stdout, `airlock v%s — Mac-local Gul <-> Herdr UDS terminal bridge

Usage:
  airlock version [--json | --contract --json]
  airlock doctor [--json | --contract --json]
  airlock config <show | init | reset [--yes | --dry-run]> [--json]
  airlock daemon <run | start | stop | restart | status> [--json]
  airlock context [--json]
  airlock clean (--older-than <Nd> | --all) [--dry-run] [--json]
  airlock help [command]
`, Version)
	}
}

func runVersion(pf parsedFlags, stdout, stderr io.Writer) int {
	if pf.dryRun || pf.yes || pf.all || pf.olderThanSet || pf.targetFlagSet {
		return writeUsageError(stdout, stderr, pf.jsonOut, "unsupported flags for 'airlock version'")
	}
	if pf.contract && !pf.jsonOut {
		return writeUsageError(stdout, stderr, false, "--contract requires --json")
	}
	if pf.contract {
		_, _ = io.WriteString(stdout, tide.FormatContract(Version))
		return 0
	}
	if pf.jsonOut {
		_, _ = fmt.Fprintf(stdout, `{"name":"airlock","version":%s}`+"\n", tide.QuoteJSON(Version))
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "airlock v%s\n", Version)
	return 0
}

func runDoctor(pf parsedFlags, stdout, stderr io.Writer, opts Options) int {
	if len(pf.positionals) > 1 {
		return writeUsageError(stdout, stderr, pf.jsonOut, "unexpected arguments to 'airlock doctor'")
	}
	if pf.targetFlagSet {
		return writeUsageError(stdout, stderr, pf.jsonOut, "'airlock doctor' does not accept -C or --target (target_kind is none)")
	}
	if pf.dryRun || pf.yes || pf.all || pf.olderThanSet {
		return writeUsageError(stdout, stderr, pf.jsonOut, "unsupported flags for 'airlock doctor'")
	}
	if pf.contract && !pf.jsonOut {
		return writeUsageError(stdout, stderr, false, "--contract requires --json")
	}

	rep := buildDoctorReport(opts)
	exitCode := 0
	if rep.Status == "blocked" {
		exitCode = 1
	}

	if pf.jsonOut {
		_, _ = io.WriteString(stdout, tide.FormatDoctor(Version, rep))
		return exitCode
	}

	_, _ = fmt.Fprintf(stdout, "airlock v%s — %s (service: %s)\n", Version, rep.Status, rep.ServiceState)
	for _, chk := range rep.Checks {
		_, _ = fmt.Fprintf(stdout, "[%s] %s: %s\n", chk.Status, chk.ID, chk.Summary)
	}
	for _, rem := range rep.Remediation {
		_, _ = fmt.Fprintf(stdout, "  fix: %s\n", rem)
	}
	return exitCode
}

func buildDoctorReport(opts Options) tide.DoctorReport {
	var checks []tide.DoctorCheck
	var remediation []string

	paths, pathErr := config.ResolvePaths(opts.Getenv)
	if pathErr != nil {
		checks = append(checks,
			tide.DoctorCheck{
				ID:      "uds.socket_path_budget",
				Status:  "fail",
				Summary: pathErr.Error(),
			},
			tide.DoctorCheck{
				ID:      "uds.state_root_permissions",
				Status:  "fail",
				Summary: "unable to validate state root due to invalid home path",
			},
			tide.DoctorCheck{
				ID:      "herdr.cli_probe",
				Status:  "pass",
				Summary: "herdr/hc runtime optional when stopped",
			},
		)
		remediation = append(remediation, "Set AIRLOCK_HOME to a canonical absolute path under 103 bytes for run/airlock.sock.")
		return tide.DoctorReport{
			Status:       "blocked",
			ServiceState: "stopped",
			Checks:       checks,
			Remediation:  remediation,
		}
	}

	if err := config.ValidateSocketPathBudget(paths.SocketPath); err != nil {
		checks = append(checks, tide.DoctorCheck{
			ID:      "uds.socket_path_budget",
			Status:  "fail",
			Summary: fmt.Sprintf("resolved socket path is %d bytes (> %d-byte macOS sun_path limit)", len(paths.SocketPath), config.MaxSocketPathBytes),
		})
		remediation = append(remediation, "Configure a shorter AIRLOCK_HOME so <AIRLOCK_HOME>/run/airlock.sock is <= 103 bytes.")
	} else {
		checks = append(checks, tide.DoctorCheck{
			ID:      "uds.socket_path_budget",
			Status:  "pass",
			Summary: fmt.Sprintf("resolved socket path is %d bytes (<= %d-byte macOS sun_path limit)", len(paths.SocketPath), config.MaxSocketPathBytes),
		})
	}

	stateSafe := true
	if err := config.InspectStateRootReadOnly(paths); err != nil {
		stateSafe = false
		checks = append(checks, tide.DoctorCheck{
			ID:      "uds.state_root_permissions",
			Status:  "fail",
			Summary: err.Error(),
		})
		remediation = append(remediation, fmt.Sprintf("Restore 0700 directory and 0600 file permissions under %s without symlinks.", paths.Home))
	} else {
		summary := "state root absent or mode 0700 (read-only probe)"
		if _, stErr := os.Lstat(paths.Home); stErr == nil {
			summary = "state root verified mode 0700 with private runtime artifacts (read-only probe)"
		}
		checks = append(checks, tide.DoctorCheck{
			ID:      "uds.state_root_permissions",
			Status:  "pass",
			Summary: summary,
		})
	}

	serviceState := "stopped"
	if stateSafe && len(paths.SocketPath) <= config.MaxSocketPathBytes {
		if st, err := os.Lstat(paths.SocketPath); err == nil && st.Mode()&os.ModeSymlink == 0 && st.Mode()&os.ModeSocket != 0 && st.Mode().Perm()&0o077 == 0 {
			if opts.ProbeDaemon(paths.SocketPath).Running {
				serviceState = "running"
			}
		}
	}

	herdrName := opts.Getenv("AIRLOCK_HERDR_BIN")
	if herdrName == "" {
		herdrName = "herdr"
	}
	hcName := opts.Getenv("AIRLOCK_HC_BIN")
	if hcName == "" {
		hcName = "hc"
	}
	resolvedHerdr, errHerdr := opts.LookPath(herdrName)
	hasHerdr := errHerdr == nil && resolvedHerdr != ""
	resolvedHC, errHC := opts.LookPath(hcName)
	hasHC := errHC == nil && resolvedHC != ""

	switch {
	case hasHerdr && hasHC:
		checks = append(checks, tide.DoctorCheck{
			ID:      "herdr.cli_probe",
			Status:  "pass",
			Summary: "herdr and hc CLIs located (non-starting dual-runtime probe)",
		})
	case hasHerdr:
		checks = append(checks, tide.DoctorCheck{
			ID:      "herdr.cli_probe",
			Status:  "pass",
			Summary: "herdr CLI located (non-starting probe; hc optional)",
		})
	case hasHC:
		checks = append(checks, tide.DoctorCheck{
			ID:      "herdr.cli_probe",
			Status:  "pass",
			Summary: "hc CLI located (non-starting probe; herdr optional)",
		})
	case serviceState == "running":
		checks = append(checks, tide.DoctorCheck{
			ID:      "herdr.cli_probe",
			Status:  "warn",
			Summary: "daemon is running while neither herdr nor hc CLI is on PATH (pane endpoints will return 503 HERDR_UNAVAILABLE)",
		})
		remediation = append(remediation, "Install 'herdr' or 'hc' on PATH (or set AIRLOCK_HERDR_BIN / AIRLOCK_HC_BIN) before restarting airlock.")
	default:
		checks = append(checks, tide.DoctorCheck{
			ID:      "herdr.cli_probe",
			Status:  "pass",
			Summary: "herdr/hc runtime optional when stopped (or compatible when present)",
		})
	}

	overall := "ready"
	for _, chk := range checks {
		if chk.Status == "fail" {
			overall = "blocked"
			break
		}
		if chk.Status == "warn" {
			overall = "degraded"
		}
	}

	return tide.DoctorReport{
		Status:       overall,
		ServiceState: serviceState,
		Checks:       checks,
		Remediation:  remediation,
	}
}

func runConfig(pf parsedFlags, stdout, stderr io.Writer, opts Options) int {
	if pf.contract || pf.all || pf.olderThanSet || pf.targetFlagSet {
		return writeUsageError(stdout, stderr, pf.jsonOut, "unsupported flags for 'airlock config'")
	}
	if len(pf.positionals) != 2 {
		return writeUsageError(stdout, stderr, pf.jsonOut, "usage: airlock config <show | init | reset [--yes | --dry-run]> [--json]")
	}

	action := pf.positionals[1]
	if action != "show" && action != "init" && action != "reset" {
		return writeUsageError(stdout, stderr, pf.jsonOut, fmt.Sprintf("unknown config subcommand %q (expected show, init, or reset)", action))
	}
	if action != "reset" && (pf.dryRun || pf.yes) {
		return writeUsageError(stdout, stderr, pf.jsonOut, fmt.Sprintf("unsupported flags for 'airlock config %s'", action))
	}

	paths, err := config.ResolvePaths(opts.Getenv)
	if err != nil {
		return writeUsageError(stdout, stderr, pf.jsonOut, err.Error())
	}

	switch action {
	case "show":
		cfg, exists, loadErr := config.LoadEffective(paths)
		if loadErr != nil {
			if errors.Is(loadErr, config.ErrInvalidConfig) || errors.Is(loadErr, config.ErrUnsafeStatePath) {
				return writeUsageError(stdout, stderr, pf.jsonOut, loadErr.Error())
			}
			return writeOperationalError(stdout, stderr, pf.jsonOut, "CONFIG_READ_FAILED", loadErr.Error())
		}
		if pf.jsonOut {
			out, fmtErr := tide.FormatEnvelopeSuccess(map[string]any{
				"path":   paths.ConfigFile,
				"exists": exists,
				"config": cfg,
			}, "")
			if fmtErr != nil {
				return writeOperationalError(stdout, stderr, true, "INTERNAL_ERROR", fmtErr.Error())
			}
			_, _ = io.WriteString(stdout, out)
			return 0
		}
		state := "defaults"
		if exists {
			state = "loaded"
		}
		_, _ = fmt.Fprintf(stdout, "# config_file: %s (%s)\n%s", paths.ConfigFile, state, config.FormatYAML(cfg))
		return 0

	case "init":
		if initErr := config.InitConfig(paths); initErr != nil {
			if errors.Is(initErr, config.ErrConfigAlreadyExists) || errors.Is(initErr, config.ErrSocketPathTooLong) || errors.Is(initErr, config.ErrUnsafeStatePath) {
				return writeUsageError(stdout, stderr, pf.jsonOut, initErr.Error())
			}
			return writeOperationalError(stdout, stderr, pf.jsonOut, "CONFIG_WRITE_FAILED", initErr.Error())
		}
		cfg := config.DefaultConfig()
		if pf.jsonOut {
			out, _ := tide.FormatEnvelopeSuccess(map[string]any{
				"action": "init",
				"path":   paths.ConfigFile,
				"config": cfg,
			}, "")
			_, _ = io.WriteString(stdout, out)
			return 0
		}
		_, _ = fmt.Fprintf(stdout, "initialized %s\n", paths.ConfigFile)
		return 0

	case "reset":
		if pf.dryRun {
			exists, chkErr := config.CheckResetTargetReadOnly(paths)
			if chkErr != nil {
				if errors.Is(chkErr, config.ErrSocketPathTooLong) || errors.Is(chkErr, config.ErrUnsafeStatePath) {
					return writeUsageError(stdout, stderr, pf.jsonOut, chkErr.Error())
				}
				return writeOperationalError(stdout, stderr, pf.jsonOut, "CONFIG_READ_FAILED", chkErr.Error())
			}
			cfg := config.DefaultConfig()
			if pf.jsonOut {
				out, _ := tide.FormatEnvelopeSuccess(map[string]any{
					"action":  "reset",
					"dry_run": true,
					"exists":  exists,
					"path":    paths.ConfigFile,
					"config":  cfg,
				}, "")
				_, _ = io.WriteString(stdout, out)
				return 0
			}
			_, _ = fmt.Fprintf(stdout, "dry-run: would reset %s to defaults\n", paths.ConfigFile)
			return 0
		}
		if !pf.yes {
			return writeUsageError(stdout, stderr, pf.jsonOut, "'airlock config reset' requires --yes (or --dry-run)")
		}
		if resetErr := config.ResetConfig(paths); resetErr != nil {
			if errors.Is(resetErr, config.ErrSocketPathTooLong) || errors.Is(resetErr, config.ErrUnsafeStatePath) {
				return writeUsageError(stdout, stderr, pf.jsonOut, resetErr.Error())
			}
			return writeOperationalError(stdout, stderr, pf.jsonOut, "CONFIG_WRITE_FAILED", resetErr.Error())
		}
		cfg := config.DefaultConfig()
		if pf.jsonOut {
			out, _ := tide.FormatEnvelopeSuccess(map[string]any{
				"action":  "reset",
				"dry_run": false,
				"path":    paths.ConfigFile,
				"config":  cfg,
			}, "")
			_, _ = io.WriteString(stdout, out)
			return 0
		}
		_, _ = fmt.Fprintf(stdout, "reset %s to defaults\n", paths.ConfigFile)
		return 0
	}
	return 2
}

func runDaemon(pf parsedFlags, stdout, stderr io.Writer, opts Options) int {
	if pf.contract || pf.dryRun || pf.yes || pf.all || pf.olderThanSet || pf.targetFlagSet {
		return writeUsageError(stdout, stderr, pf.jsonOut, "unsupported flags for 'airlock daemon'")
	}
	if len(pf.positionals) != 2 {
		return writeUsageError(stdout, stderr, pf.jsonOut, "usage: airlock daemon <run | start | stop | restart | status> [--json]")
	}

	action := pf.positionals[1]
	switch action {
	case "run", "start", "stop", "restart", "status":
	default:
		return writeUsageError(stdout, stderr, pf.jsonOut, fmt.Sprintf("unknown daemon subcommand %q (expected run, start, stop, restart, or status)", action))
	}

	paths, err := config.ResolvePaths(opts.Getenv)
	if err != nil {
		return writeUsageError(stdout, stderr, pf.jsonOut, err.Error())
	}
	if err := config.ValidateSocketPathBudget(paths.SocketPath); err != nil {
		return writeUsageError(stdout, stderr, pf.jsonOut, err.Error())
	}

	switch action {
	case "run":
		if pf.jsonOut {
			return writeUsageError(stdout, stderr, true, "'airlock daemon run' does not accept --json")
		}
		if runErr := daemon.RunForeground(opts.DaemonContext, paths, Version, opts.BuildUDS); runErr != nil {
			if errors.Is(runErr, config.ErrSocketPathTooLong) {
				return writeUsageError(stdout, stderr, false, runErr.Error())
			}
			_, _ = fmt.Fprintf(stderr, "airlock: %v\n", runErr)
			return 1
		}
		return 0

	case "status":
		rep, stErr := daemon.Status(paths)
		if stErr != nil {
			if errors.Is(stErr, config.ErrSocketPathTooLong) {
				return writeUsageError(stdout, stderr, pf.jsonOut, stErr.Error())
			}
			return writeOperationalError(stdout, stderr, pf.jsonOut, "DAEMON_STATUS_FAILED", stErr.Error())
		}
		if pf.jsonOut {
			out, _ := tide.FormatEnvelopeSuccess(rep, "")
			_, _ = io.WriteString(stdout, out)
			return 0
		}
		if rep.ServiceState == "running" && rep.PID != nil {
			_, _ = fmt.Fprintf(stdout, "airlock daemon: running (socket: %s, pid: %d)\n", rep.SocketPath, *rep.PID)
		} else {
			_, _ = fmt.Fprintf(stdout, "airlock daemon: %s (socket: %s)\n", rep.ServiceState, rep.SocketPath)
		}
		return 0

	case "start":
		rep, alreadyRunning, startErr := daemon.StartBackground(paths, "", opts.Environ())
		if startErr != nil {
			return writeOperationalError(stdout, stderr, pf.jsonOut, "DAEMON_START_FAILED", startErr.Error())
		}
		if pf.jsonOut {
			out, _ := tide.FormatEnvelopeSuccess(map[string]any{
				"action":          "start",
				"already_running": alreadyRunning,
				"service_state":   rep.ServiceState,
				"socket_path":     rep.SocketPath,
				"pid":             rep.PID,
				"instance_id":     rep.InstanceID,
			}, "")
			_, _ = io.WriteString(stdout, out)
			return 0
		}
		if rep.PID != nil {
			_, _ = fmt.Fprintf(stdout, "airlock daemon: running (socket: %s, pid: %d)\n", rep.SocketPath, *rep.PID)
		} else {
			_, _ = fmt.Fprintf(stdout, "airlock daemon: running (socket: %s)\n", rep.SocketPath)
		}
		return 0

	case "stop":
		stopped, stopErr := daemon.Stop(paths)
		if stopErr != nil {
			return writeOperationalError(stdout, stderr, pf.jsonOut, "DAEMON_STOP_FAILED", stopErr.Error())
		}
		if pf.jsonOut {
			out, _ := tide.FormatEnvelopeSuccess(map[string]any{
				"action":        "stop",
				"was_running":   stopped,
				"service_state": "stopped",
				"socket_path":   paths.SocketPath,
			}, "")
			_, _ = io.WriteString(stdout, out)
			return 0
		}
		_, _ = fmt.Fprintf(stdout, "airlock daemon: stopped (socket: %s)\n", paths.SocketPath)
		return 0

	case "restart":
		_, stopErr := daemon.Stop(paths)
		if stopErr != nil {
			return writeOperationalError(stdout, stderr, pf.jsonOut, "DAEMON_STOP_FAILED", stopErr.Error())
		}
		rep, _, startErr := daemon.StartBackground(paths, "", opts.Environ())
		if startErr != nil {
			return writeOperationalError(stdout, stderr, pf.jsonOut, "DAEMON_START_FAILED", startErr.Error())
		}
		if pf.jsonOut {
			out, _ := tide.FormatEnvelopeSuccess(map[string]any{
				"action":        "restart",
				"service_state": rep.ServiceState,
				"socket_path":   rep.SocketPath,
				"pid":           rep.PID,
				"instance_id":   rep.InstanceID,
			}, "")
			_, _ = io.WriteString(stdout, out)
			return 0
		}
		if rep.PID != nil {
			_, _ = fmt.Fprintf(stdout, "airlock daemon: running (socket: %s, pid: %d)\n", rep.SocketPath, *rep.PID)
		} else {
			_, _ = fmt.Fprintf(stdout, "airlock daemon: running (socket: %s)\n", rep.SocketPath)
		}
		return 0
	}
	return 2
}

func runClean(pf parsedFlags, stdout, stderr io.Writer, opts Options) int {
	if pf.contract || pf.yes {
		return writeUsageError(stdout, stderr, pf.jsonOut, "unsupported flags for 'airlock clean'")
	}
	if pf.targetFlagSet {
		return writeUsageError(stdout, stderr, pf.jsonOut, "'airlock clean' supports global scope only and rejects -C / --target")
	}
	if len(pf.positionals) > 1 {
		return writeUsageError(stdout, stderr, pf.jsonOut, "unexpected positional arguments to 'airlock clean'")
	}

	sel, selErr := daemon.ParseCleanSelector(pf.all, pf.olderThanSet, pf.olderThan, pf.dryRun, opts.Now())
	if selErr != nil {
		return writeUsageError(stdout, stderr, pf.jsonOut, selErr.Error())
	}

	paths, pathErr := config.ResolvePaths(opts.Getenv)
	if pathErr != nil {
		return writeUsageError(stdout, stderr, pf.jsonOut, pathErr.Error())
	}

	rep, cleanErr := daemon.CleanGlobal(paths, sel)
	if cleanErr != nil {
		if errors.Is(cleanErr, config.ErrSocketPathTooLong) || errors.Is(cleanErr, config.ErrUnsafeStatePath) {
			return writeUsageError(stdout, stderr, pf.jsonOut, cleanErr.Error())
		}
		return writeOperationalError(stdout, stderr, pf.jsonOut, "CLEAN_FAILED", cleanErr.Error())
	}

	if pf.jsonOut {
		out, fmtErr := tide.FormatEnvelopeSuccess(rep, "")
		if fmtErr != nil {
			return writeOperationalError(stdout, stderr, true, "INTERNAL_ERROR", fmtErr.Error())
		}
		_, _ = io.WriteString(stdout, out)
		return 0
	}

	mode := "cleaned"
	if rep.DryRun {
		mode = "dry-run"
	}
	_, _ = fmt.Fprintf(stdout, "airlock clean (%s, scope=%s): %d artifact(s), preserved config.yaml\n", mode, rep.Scope, rep.DeletedCount)
	return 0
}
