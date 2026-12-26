package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"airlock/internal/cli"
	"airlock/internal/herdr"
)

func TestCLIGinkgoSuite(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "Internal CLI Suite")
}

type stubHerdrClient struct {
	terms []herdr.RawTerminal
}

func (s stubHerdrClient) DiscoverSessions(context.Context) ([]herdr.DiscoveredSession, error) {
	return []herdr.DiscoveredSession{{
		SessionName:    "default",
		SessionID:      "core:default",
		State:          "running",
		IsDefault:      true,
		Deletable:      false,
		CoreID:         "core_test",
		PID:            100,
		Version:        "0.1.22",
		LivePanes:      len(s.terms),
		LivePanesKnown: true,
		TotalPanes:     len(s.terms),
	}}, nil
}

func (s stubHerdrClient) ServerStatus(context.Context, string) (herdr.CoreInfo, error) {
	return herdr.CoreInfo{ID: "core_test", PID: 100, Version: "0.1.22"}, nil
}

func (s stubHerdrClient) ListTerminals(context.Context, string) ([]herdr.RawTerminal, error) {
	return s.terms, nil
}

func (s stubHerdrClient) GetTerminal(context.Context, string, string) (herdr.RawTerminal, error) {
	return herdr.RawTerminal{}, herdr.ErrPaneNotFound
}

func (s stubHerdrClient) ReadScrollback(context.Context, string, string, int) ([]string, error) {
	return nil, nil
}

func (s stubHerdrClient) SendInput(context.Context, string, string, []byte) error {
	return nil
}

func (s stubHerdrClient) ResizeTerminal(context.Context, string, string, int, int) error {
	return nil
}

type noopGitResolver struct{}

func (noopGitResolver) ResolveGitRefs(context.Context, string) []string { return nil }

var _ = Describe("TIDE-CLI option-position independence and airlock context", func() {
	It("accepts flags before or after subcommands", func() {
		var out1, err1 bytes.Buffer
		Expect(cli.Run([]string{"--contract", "--json", "version"}, &out1, &err1)).To(Equal(0))
		Expect(err1.String()).To(BeEmpty())

		var out2, err2 bytes.Buffer
		Expect(cli.Run([]string{"version", "--json", "--contract"}, &out2, &err2)).To(Equal(0))
		Expect(out1.String()).To(Equal(out2.String()))
	})

	It("projects scoped panes and caller AQUARIUM_CONTEXT refs in airlock context --json", func() {
		tmpBase, err := os.MkdirTemp("/tmp", "al-ctx-*")
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(func() { _ = os.RemoveAll(tmpBase) })

		fixedNow := time.Date(2026, 12, 23, 2, 0, 0, 0, time.UTC)
		bridge := herdr.NewBridge(
			stubHerdrClient{
				terms: []herdr.RawTerminal{
					{
						Address:          "t3",
						Name:             "worker-1",
						State:            "live",
						CreatedMs:        1798000000000,
						ProgramStartedMs: 1798000000500,
						Cwd:              "/Users/example/src/project",
						Status:           &herdr.RawStatus{State: "blocked", Kind: "permission", App: "claude"},
						Labels:           map[string]string{"subagent_pane": "1", "aq_context": "aq:aquarium:epic:EPIC-002"},
					},
				},
			},
			noopGitResolver{},
			func(p string) (string, error) { return p, nil },
			func() time.Time { return fixedNow },
		)

		opts := cli.Options{
			Getenv: func(k string) string {
				switch k {
				case "AIRLOCK_HOME":
					return filepath.Join(tmpBase, "home")
				case "AQUARIUM_CONTEXT":
					return `{"v":1,"refs":["aq:podway:session:sess_1234","invalid_ignored"]}`
				default:
					return ""
				}
			},
			ProbeDaemon: func(string) cli.DaemonProbeResult { return cli.DaemonProbeResult{Running: false} },
			HerdrBridge: bridge,
			Now:         func() time.Time { return fixedNow },
		}

		var out, errBuf bytes.Buffer
		Expect(cli.RunWithOptions([]string{"context", "--json"}, &out, &errBuf, opts)).To(Equal(0))
		Expect(errBuf.String()).To(BeEmpty())

		var env struct {
			Schema string `json:"schema"`
			OK     bool   `json:"ok"`
			Data   struct {
				ServiceState string              `json:"service_state"`
				CallerRefs   []string            `json:"caller_context_refs"`
				Panes        []herdr.PaneSummary `json:"panes"`
			} `json:"data"`
		}
		Expect(json.Unmarshal(out.Bytes(), &env)).To(Succeed())
		Expect(env.Schema).To(Equal("airlock.envelope/v1"))
		Expect(env.OK).To(BeTrue())
		Expect(env.Data.ServiceState).To(Equal("stopped"))
		Expect(env.Data.CallerRefs).To(Equal([]string{"aq:podway:session:sess_1234"}))
		Expect(env.Data.Panes).To(HaveLen(1))
		Expect(env.Data.Panes[0].OSC7501.State).To(Equal("blocked"))
	})
})
