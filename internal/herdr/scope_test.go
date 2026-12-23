package herdr_test

import (
	"os"
	"path/filepath"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"airlock/internal/herdr"
)

func TestHerdrGinkgoSuite(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "Internal Herdr Adapter Suite")
}

var _ = Describe("Pane generation fencing and workspace/agent allowlist", func() {
	It("computes deterministic positive pane_generation values that change on respawn or program restart", func() {
		g1 := herdr.ComputePaneGeneration("core_default", "t3", 1798000000000, 1798000000500)
		g1Repeat := herdr.ComputePaneGeneration("core_default", "t3", 1798000000000, 1798000000500)
		Expect(g1).To(BeNumerically(">=", uint64(1)))
		Expect(g1).To(Equal(g1Repeat))

		// Foreground program restart changes program_started_ms -> distinct generation.
		gRestarted := herdr.ComputePaneGeneration("core_default", "t3", 1798000000000, 1798000009999)
		Expect(gRestarted).NotTo(Equal(g1))

		// Respawned pane reusing address t3 changes created_ms -> distinct generation.
		gRespawned := herdr.ComputePaneGeneration("core_default", "t3", 1798000010000, 1798000000500)
		Expect(gRespawned).NotTo(Equal(g1))

		// New herdr-core instance changes core.id -> distinct generation.
		gNewCore := herdr.ComputePaneGeneration("core_second", "t3", 1798000000000, 1798000000500)
		Expect(gNewCore).NotTo(Equal(g1))
	})

	It("exposes only registered workspace panes and agent-allocated panes while blocking symlink escapes and personal shells", func() {
		tmpDir := GinkgoT().TempDir()
		workspace := filepath.Join(tmpDir, "workspace")
		subProject := filepath.Join(workspace, "sub")
		outside := filepath.Join(tmpDir, "personal-shell")
		Expect(os.MkdirAll(subProject, 0o700)).To(Succeed())
		Expect(os.MkdirAll(outside, 0o700)).To(Succeed())

		// Symlink inside workspace pointing outside workspace must be rejected via realpath.
		escapeLink := filepath.Join(workspace, "escape-link")
		Expect(os.Symlink(outside, escapeLink)).To(Succeed())

		roots := []string{workspace}

		personalPane := herdr.RawTerminal{
			Address: "t1",
			Name:    "root-zsh",
			Cwd:     outside,
		}
		Expect(herdr.IsTerminalAllowed(personalPane, roots, nil)).To(BeFalse())

		symlinkEscapePane := herdr.RawTerminal{
			Address: "t2",
			Name:    "escaped-zsh",
			Cwd:     escapeLink,
		}
		Expect(herdr.IsTerminalAllowed(symlinkEscapePane, roots, nil)).To(BeFalse())

		workspacePane := herdr.RawTerminal{
			Address: "t3",
			Name:    "project-dev",
			Cwd:     subProject,
		}
		Expect(herdr.IsTerminalAllowed(workspacePane, roots, nil)).To(BeTrue())

		subagentPane := herdr.RawTerminal{
			Address: "t4",
			Name:    "worker-1",
			Cwd:     outside,
			Labels:  map[string]string{"subagent_pane": "1"},
		}
		Expect(herdr.IsTerminalAllowed(subagentPane, nil, nil)).To(BeTrue())

		aqLabeledPane := herdr.RawTerminal{
			Address: "t5",
			Name:    "epic-worker",
			Cwd:     outside,
			Labels:  map[string]string{"aq_context": "aq:aquarium:epic:EPIC-002"},
		}
		Expect(herdr.IsTerminalAllowed(aqLabeledPane, nil, nil)).To(BeTrue())

		malformedLabelPane := herdr.RawTerminal{
			Address: "t6",
			Name:    "forged",
			Cwd:     outside,
			Labels:  map[string]string{"aq_context": "not-a-valid-ref"},
		}
		Expect(herdr.IsTerminalAllowed(malformedLabelPane, nil, nil)).To(BeFalse())
	})
})
