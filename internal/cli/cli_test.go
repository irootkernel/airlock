package cli_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"airlock/internal/cli"
	"airlock/internal/tide"
)

func TestVersionAndContractSurfaces(t *testing.T) {
	t.Parallel()

	var out, errBuf bytes.Buffer
	code := cli.Run([]string{"version"}, &out, &errBuf)
	if code != 0 || out.String() != "airlock v"+cli.Version+"\n" || errBuf.Len() != 0 {
		t.Fatalf("version human failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = cli.Run([]string{"--version"}, &out, &errBuf)
	if code != 0 || out.String() != "airlock v"+cli.Version+"\n" {
		t.Fatalf("--version failed: code=%d out=%q", code, out.String())
	}

	for _, argv := range [][]string{{"version", "--json"}, {"--json", "version"}} {
		out.Reset()
		errBuf.Reset()
		code = cli.Run(argv, &out, &errBuf)
		if code != 0 || errBuf.Len() != 0 {
			t.Fatalf("%v failed: code=%d err=%q", argv, code, errBuf.String())
		}
		var parsed map[string]string
		if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
			t.Fatalf("invalid json: %v", err)
		}
		if parsed["name"] != "airlock" || parsed["version"] != "0.1.0" {
			t.Fatalf("expected bare SemVer 0.1.0, got %#v", parsed)
		}
	}

	out.Reset()
	errBuf.Reset()
	code = cli.Run([]string{"version", "--contract"}, &out, &errBuf)
	if code != 2 || out.Len() != 0 || !strings.HasPrefix(errBuf.String(), "airlock: ") {
		t.Fatalf("expected exit 2 on --contract without --json: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = cli.RunWithOptions([]string{"version", "--contract", "--json"}, &out, &errBuf, cli.Options{
		Getenv: func(string) string { return "relative-unusable-home" },
	})
	if code != 0 || errBuf.Len() != 0 {
		t.Fatalf("contract json must succeed under zero-access: code=%d err=%q", code, errBuf.String())
	}
	var contract struct {
		Schema       string `json:"schema"`
		PairedSkills []struct {
			Name       string `json:"name"`
			RelDir     string `json:"relative_source_dir"`
			TreeDigest string `json:"tree_digest"`
		} `json:"paired_skills"`
	}
	if err := json.Unmarshal(out.Bytes(), &contract); err != nil {
		t.Fatalf("invalid contract json: %v", err)
	}
	if contract.Schema != "tide.contract/v1" || len(contract.PairedSkills) != 1 || contract.PairedSkills[0].TreeDigest != tide.UseAirlockTreeDigest {
		t.Fatalf("unexpected contract payload: %#v", contract)
	}

	out.Reset()
	errBuf.Reset()
	code = cli.Run([]string{"version", "--contract", "--json", "--definitely-unknown-flag"}, &out, &errBuf)
	if code != 2 || errBuf.Len() != 0 {
		t.Fatalf("expected exit 2 with empty stderr, got code=%d stderr=%q", code, errBuf.String())
	}
	var tideErr struct {
		Schema string `json:"schema"`
		Error  struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(out.Bytes(), &tideErr); err != nil || tideErr.Schema != "tide.error/v1" || tideErr.Error.Code != "INVALID_USAGE" {
		t.Fatalf("expected tide.error/v1 INVALID_USAGE, got %q (err=%v)", out.String(), err)
	}
}

func TestHelpSurfaces(t *testing.T) {
	t.Parallel()

	for _, argv := range [][]string{
		{},
		{"-h"},
		{"--help"},
		{"help"},
		{"help", "version"},
		{"doctor", "--help"},
	} {
		var out, errBuf bytes.Buffer
		code := cli.Run(argv, &out, &errBuf)
		if code != 0 || out.Len() == 0 || errBuf.Len() != 0 {
			t.Fatalf("help %v failed: code=%d out=%q err=%q", argv, code, out.String(), errBuf.String())
		}
	}
}

func TestDoctorZeroWriteAndStoppedServiceInvariant(t *testing.T) {
	t.Parallel()

	tmpBase, err := os.MkdirTemp("/tmp", "al-doc-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpBase) })

	absentHome := filepath.Join(tmpBase, "nonexistent")
	isolatedState := filepath.Join(tmpBase, "xdg-state")
	opts := cli.Options{
		Getenv: func(k string) string {
			switch k {
			case "AIRLOCK_HOME":
				return absentHome
			case "XDG_STATE_HOME":
				return isolatedState
			default:
				return ""
			}
		},
		LookPath: func(string) (string, error) {
			return "", errors.New("hc not installed")
		},
		ProbeDaemon: func(string) cli.DaemonProbeResult {
			return cli.DaemonProbeResult{Running: false}
		},
	}

	var out, errBuf bytes.Buffer
	code := cli.RunWithOptions([]string{"doctor", "--contract", "--json"}, &out, &errBuf, opts)
	if code != 0 || errBuf.Len() != 0 {
		t.Fatalf("doctor --contract --json failed: code=%d err=%q out=%q", code, errBuf.String(), out.String())
	}
	if _, statErr := os.Lstat(absentHome); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("doctor must make zero filesystem writes in absent AIRLOCK_HOME")
	}

	var doc struct {
		Schema       string `json:"schema"`
		Status       string `json:"status"`
		ServiceState string `json:"service_state"`
		Target       struct {
			Kind string `json:"kind"`
			Root any    `json:"root"`
		} `json:"target"`
		Checks []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"checks"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("invalid tide.doctor/v1 json: %v", err)
	}
	if doc.Schema != "tide.doctor/v1" || doc.Status != "ready" || doc.ServiceState != "stopped" || doc.Target.Kind != "none" || doc.Target.Root != nil {
		t.Fatalf("unexpected stopped doctor payload: %#v", doc)
	}
	for _, chk := range doc.Checks {
		if chk.Status != "pass" {
			t.Fatalf("stopped daemon / absent hc must pass all checks, got %#v", chk)
		}
	}

	out.Reset()
	errBuf.Reset()
	code = cli.RunWithOptions([]string{"doctor", "-C", "/tmp", "--json"}, &out, &errBuf, opts)
	if code != 2 || errBuf.Len() != 0 || !strings.Contains(out.String(), `"INVALID_USAGE"`) {
		t.Fatalf("expected INVALID_USAGE on doctor -C: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	overlongOpts := opts
	overlongOpts.Getenv = func(k string) string {
		if k == "AIRLOCK_HOME" {
			return "/" + strings.Repeat("x", 95)
		}
		return opts.Getenv(k)
	}
	out.Reset()
	errBuf.Reset()
	code = cli.RunWithOptions([]string{"doctor", "--json"}, &out, &errBuf, overlongOpts)
	if code != 1 || !strings.Contains(out.String(), `"status":"blocked"`) {
		t.Fatalf("expected blocked exit 1 on overlong socket path: code=%d out=%q", code, out.String())
	}
}

func TestConfigSubcommandLifecycle(t *testing.T) {
	t.Parallel()

	tmpBase, err := os.MkdirTemp("/tmp", "al-cli-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpBase) })

	home := filepath.Join(tmpBase, "home")
	opts := cli.Options{
		Getenv: func(k string) string {
			if k == "AIRLOCK_HOME" {
				return home
			}
			return ""
		},
	}

	cfgPath := filepath.Join(home, "config.yaml")

	var out, errBuf bytes.Buffer
	if code := cli.RunWithOptions([]string{"config", "show"}, &out, &errBuf, opts); code != 0 {
		t.Fatalf("config show failed: code=%d err=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), cfgPath) {
		t.Fatalf("config show stdout must name config file path %q, got %q", cfgPath, out.String())
	}
	if _, statErr := os.Lstat(home); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("config show must not create AIRLOCK_HOME")
	}

	out.Reset()
	errBuf.Reset()
	if code := cli.RunWithOptions([]string{"config", "init"}, &out, &errBuf, opts); code != 0 {
		t.Fatalf("config init failed: code=%d err=%q", code, errBuf.String())
	}
	initialBytes, readErr := os.ReadFile(cfgPath)
	if readErr != nil {
		t.Fatalf("read initial config.yaml: %v", readErr)
	}

	out.Reset()
	errBuf.Reset()
	if code := cli.RunWithOptions([]string{"config", "init"}, &out, &errBuf, opts); code != 2 {
		t.Fatalf("duplicate config init must exit 2, got %d", code)
	}

	sentinelBytes := append(append([]byte(nil), initialBytes...), []byte("# custom-sentinel\n")...)
	if err := os.WriteFile(cfgPath, sentinelBytes, 0o600); err != nil {
		t.Fatalf("write sentinel config.yaml: %v", err)
	}

	// config reset --dry-run must exit 0 without modifying config.yaml.
	for _, dryArgs := range [][]string{{"config", "reset", "--dry-run"}, {"config", "reset", "--dry-run", "--json"}} {
		out.Reset()
		errBuf.Reset()
		if code := cli.RunWithOptions(dryArgs, &out, &errBuf, opts); code != 0 || errBuf.Len() != 0 {
			t.Fatalf("%v failed: code=%d out=%q err=%q", dryArgs, code, out.String(), errBuf.String())
		}
		afterDry, _ := os.ReadFile(cfgPath)
		if !bytes.Equal(afterDry, sentinelBytes) {
			t.Fatalf("%v mutated config.yaml", dryArgs)
		}
	}

	// config reset without --yes must refuse (exit 2) without modifying config.yaml.
	out.Reset()
	errBuf.Reset()
	if code := cli.RunWithOptions([]string{"config", "reset"}, &out, &errBuf, opts); code != 2 || out.Len() != 0 || errBuf.Len() == 0 {
		t.Fatalf("config reset without --yes must exit 2 on stderr, got code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := cli.RunWithOptions([]string{"config", "reset", "--json"}, &out, &errBuf, opts); code != 2 || errBuf.Len() != 0 || !strings.Contains(out.String(), `"INVALID_USAGE"`) {
		t.Fatalf("config reset --json without --yes must exit 2 INVALID_USAGE, got code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	afterRefusal, _ := os.ReadFile(cfgPath)
	if !bytes.Equal(afterRefusal, sentinelBytes) {
		t.Fatalf("refused config reset mutated config.yaml")
	}

	// config reset --yes must restore config.yaml byte-for-byte to defaults.
	out.Reset()
	errBuf.Reset()
	if code := cli.RunWithOptions([]string{"config", "reset", "--yes"}, &out, &errBuf, opts); code != 0 || errBuf.Len() != 0 {
		t.Fatalf("config reset --yes failed: code=%d err=%q", code, errBuf.String())
	}
	afterReset, _ := os.ReadFile(cfgPath)
	if !bytes.Equal(afterReset, initialBytes) {
		t.Fatalf("config reset --yes did not restore default config.yaml bytes")
	}

	out.Reset()
	errBuf.Reset()
	if code := cli.RunWithOptions([]string{"config", "reset", "--yes", "--json"}, &out, &errBuf, opts); code != 0 {
		t.Fatalf("config reset --yes --json failed: code=%d err=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"schema":"airlock.envelope/v1"`) {
		t.Fatalf("expected airlock.envelope/v1, got %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := cli.RunWithOptions([]string{"config", "--definitely-unknown-subcommand"}, &out, &errBuf, opts); code != 2 || out.Len() != 0 || errBuf.Len() == 0 {
		t.Fatalf("expected exit 2 on unknown config flag: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
}

func TestDaemonStatusAndCleanCLIGrammar(t *testing.T) {
	t.Parallel()

	tmpBase, err := os.MkdirTemp("/tmp", "al-cln-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpBase) })

	home := filepath.Join(tmpBase, "home")
	opts := cli.Options{
		Getenv: func(k string) string {
			if k == "AIRLOCK_HOME" {
				return home
			}
			return ""
		},
	}

	var out, errBuf bytes.Buffer
	if code := cli.RunWithOptions([]string{"daemon", "status", "--json"}, &out, &errBuf, opts); code != 0 {
		t.Fatalf("daemon status --json failed: code=%d err=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"service_state":"stopped"`) {
		t.Fatalf("expected stopped service_state, got %q", out.String())
	}
	if _, statErr := os.Lstat(home); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("daemon status must be read-only on absent home")
	}

	for _, badArgs := range [][]string{
		{"clean", "-C", "/tmp", "--all", "--json"},
		{"clean", "--target=/tmp", "--all", "--json"},
		{"clean", "--json"},
		{"clean", "--all", "--older-than", "7d", "--json"},
		{"clean", "--older-than", "0d", "--json"},
		{"clean", "--older-than", "999999999999999999999d", "--json"},
	} {
		out.Reset()
		errBuf.Reset()
		code := cli.RunWithOptions(badArgs, &out, &errBuf, opts)
		if code != 2 || errBuf.Len() != 0 || !strings.Contains(out.String(), `"INVALID_USAGE"`) {
			t.Fatalf("expected exit 2 INVALID_USAGE for %v, got code=%d out=%q err=%q", badArgs, code, out.String(), errBuf.String())
		}
	}

	out.Reset()
	errBuf.Reset()
	if code := cli.RunWithOptions([]string{"clean", "--all", "--dry-run", "--json"}, &out, &errBuf, opts); code != 0 {
		t.Fatalf("clean --all --dry-run --json failed: code=%d err=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"preserved_config":true`) {
		t.Fatalf("expected preserved_config:true, got %q", out.String())
	}
}
