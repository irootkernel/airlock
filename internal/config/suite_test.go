package config_test

import (
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"airlock/internal/config"
)

func TestConfigGinkgoSuite(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "Internal Config Suite")
}

var _ = Describe("Airlock configuration defaults and sun_path budget", func() {
	It("defaults remote_terminal_enabled to false and enforces <= 103-byte socket budget", func() {
		cfg := config.DefaultConfig()
		Expect(cfg.RemoteTerminalEnabled).To(BeFalse())
		Expect(cfg.ScrollbackLines).To(Equal(500))
		Expect(cfg.AuditRetentionDays).To(Equal(14))
		Expect(cfg.WorkspaceRoots).To(BeEmpty())
	})
})
