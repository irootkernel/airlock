package cli_test

import (
	"bytes"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"airlock/internal/cli"
)

func TestCLIGinkgoSuite(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "Internal CLI Suite")
}

var _ = Describe("TIDE-CLI option-position independence", func() {
	It("accepts flags before or after subcommands", func() {
		var out1, err1 bytes.Buffer
		Expect(cli.Run([]string{"--contract", "--json", "version"}, &out1, &err1)).To(Equal(0))
		Expect(err1.String()).To(BeEmpty())

		var out2, err2 bytes.Buffer
		Expect(cli.Run([]string{"version", "--json", "--contract"}, &out2, &err2)).To(Equal(0))
		Expect(out1.String()).To(Equal(out2.String()))
	})
})
