package daemon_test

import (
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"airlock/internal/daemon"
)

func TestDaemonGinkgoSuite(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "Internal Daemon Suite")
}

var _ = Describe("Daemon environment hygiene and clean selector validation", func() {
	It("strips AQUARIUM_CONTEXT and accepts bounded positive day selectors", func() {
		cleaned := daemon.StripAquariumContextEnv([]string{"A=1", "AQUARIUM_CONTEXT={}", "B=2"})
		Expect(cleaned).To(Equal([]string{"A=1", "B=2"}))

		sel, err := daemon.ParseCleanSelector(false, true, "14d", true, time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC))
		Expect(err).NotTo(HaveOccurred())
		Expect(sel.OlderThanDays).To(Equal(14))
		Expect(sel.DryRun).To(BeTrue())
	})
})
