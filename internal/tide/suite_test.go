package tide_test

import (
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"airlock/internal/tide"
)

func TestTideGinkgoSuite(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "Internal TIDE Suite")
}

var _ = Describe("TIDE v1.0 wire contracts", func() {
	It("embeds a valid 64-hex tide-tree-sha256/v1 digest for skills/use-airlock", func() {
		Expect(tide.UseAirlockTreeDigest).To(MatchRegexp(`^tide-tree-sha256/v1:[0-9a-f]{64}$`))
	})
})
