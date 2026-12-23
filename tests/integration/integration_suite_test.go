package integration_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var (
	suiteBinDir string
	fakeHCBin   string
)

func TestIntegrationSuite(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "Airlock UDS & Fake-hc Integration Suite")
}

var _ = BeforeSuite(func() {
	var err error
	suiteBinDir, err = os.MkdirTemp("/tmp", "al-bin-*")
	Expect(err).NotTo(HaveOccurred())

	fakeHCBin = filepath.Join(suiteBinDir, "fakehc")
	cmd := exec.Command("go", "build", "-trimpath", "-o", fakeHCBin, "./fakehc")
	out, err := cmd.CombinedOutput()
	Expect(err).NotTo(HaveOccurred(), string(out))
})

var _ = AfterSuite(func() {
	if suiteBinDir != "" {
		_ = os.RemoveAll(suiteBinDir)
	}
})
