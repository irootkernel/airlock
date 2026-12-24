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
	suiteBinDir  string
	fakeHCBin    string
	fakeHerdrBin string
)

func TestIntegrationSuite(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "Airlock UDS, Fake-herdr & Fake-hc Integration Suite")
}

var _ = BeforeSuite(func() {
	var err error
	suiteBinDir, err = os.MkdirTemp("/tmp", "al-bin-*")
	Expect(err).NotTo(HaveOccurred())

	fakeHCBin = filepath.Join(suiteBinDir, "fakehc")
	cmdHC := exec.Command("go", "build", "-trimpath", "-o", fakeHCBin, "./fakehc")
	outHC, err := cmdHC.CombinedOutput()
	Expect(err).NotTo(HaveOccurred(), string(outHC))

	fakeHerdrBin = filepath.Join(suiteBinDir, "fakeherdr")
	cmdHerdr := exec.Command("go", "build", "-trimpath", "-o", fakeHerdrBin, "./fakeherdr")
	outHerdr, err := cmdHerdr.CombinedOutput()
	Expect(err).NotTo(HaveOccurred(), string(outHerdr))
})

var _ = AfterSuite(func() {
	if suiteBinDir != "" {
		_ = os.RemoveAll(suiteBinDir)
	}
})
