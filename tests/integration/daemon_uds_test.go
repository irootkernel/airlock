package integration_test

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"airlock/internal/config"
	"airlock/internal/daemon"
)

var _ = Describe("Local UDS daemon lifecycle and non-invasive herdr boundary", func() {
	var (
		shortRoot string
		paths     config.Paths
	)

	BeforeEach(func() {
		var err error
		shortRoot, err = os.MkdirTemp("/tmp", "al-u-*")
		Expect(err).NotTo(HaveOccurred())

		paths, err = config.ResolvePaths(func(k string) string {
			if k == "AIRLOCK_HOME" {
				return filepath.Join(shortRoot, "h")
			}
			return ""
		})
		Expect(err).NotTo(HaveOccurred())
		Expect(len(paths.SocketPath)).To(BeNumerically("<=", config.MaxSocketPathBytes))
	})

	AfterEach(func() {
		if shortRoot != "" {
			_ = os.RemoveAll(shortRoot)
		}
	})

	It("binds 0600 UDS inside 0700 home, enforces flock exclusivity, and leaves fake hc alive on shutdown", func() {
		// Launch a background fakehc sleeper simulating a live herdr-core server process.
		hcProc := exec.Command(fakeHCBin, "__hold_alive__")
		Expect(hcProc.Start()).To(Succeed())
		DeferCleanup(func() {
			if hcProc.Process != nil {
				_ = hcProc.Process.Kill()
				_, _ = hcProc.Process.Wait()
			}
		})

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		errCh := make(chan error, 1)
		go func() {
			errCh <- daemon.RunForeground(ctx, paths, "0.1.0", nil)
		}()

		Eventually(func() string {
			rep, err := daemon.Status(paths)
			if err != nil {
				return ""
			}
			return rep.ServiceState
		}, 3*time.Second, 20*time.Millisecond).Should(Equal("running"))

		// Verify 0700 directory modes and 0600 socket & stepup.key modes.
		homeInfo, err := os.Lstat(paths.Home)
		Expect(err).NotTo(HaveOccurred())
		Expect(homeInfo.Mode().Perm()).To(Equal(os.FileMode(0o700)))

		runInfo, err := os.Lstat(paths.RunDir)
		Expect(err).NotTo(HaveOccurred())
		Expect(runInfo.Mode().Perm()).To(Equal(os.FileMode(0o700)))

		sockInfo, err := os.Lstat(paths.SocketPath)
		Expect(err).NotTo(HaveOccurred())
		Expect(sockInfo.Mode() & os.ModeSocket).NotTo(BeZero())
		Expect(sockInfo.Mode().Perm()).To(Equal(os.FileMode(0o600)))

		keyInfo, err := os.Lstat(paths.StepupKeyPath)
		Expect(err).NotTo(HaveOccurred())
		Expect(keyInfo.Mode().Perm()).To(Equal(os.FileMode(0o600)))
		Expect(keyInfo.Size()).To(Equal(int64(32)))

		// Second foreground instance must refuse due to flock exclusivity.
		dupCtx, dupCancel := context.WithCancel(context.Background())
		defer dupCancel()
		Expect(daemon.RunForeground(dupCtx, paths, "0.1.0", nil)).To(MatchError(daemon.ErrAlreadyRunning))

		// Verify Host: localhost HTTP/1.1 request over UDS succeeds via LOCAL_PEERCRED same-UID check.
		udsClient := &http.Client{
			Transport: &http.Transport{
				DisableKeepAlives: true,
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "unix", paths.SocketPath)
				},
			},
			Timeout: 2 * time.Second,
		}
		resp, err := udsClient.Get("http://localhost/aquarium/v1/describe")
		Expect(err).NotTo(HaveOccurred())
		defer func() { _ = resp.Body.Close() }()
		Expect(resp.StatusCode).To(Equal(http.StatusOK))

		var desc map[string]any
		Expect(json.NewDecoder(resp.Body).Decode(&desc)).To(Succeed())
		Expect(desc["schema"]).To(Equal("aquarium.describe/v1"))
		Expect(desc["peer_check"]).To(Equal("uid"))

		// Graceful shutdown unlinks airlock.sock and leaves fakehc alive.
		cancel()
		Expect(<-errCh).NotTo(HaveOccurred())

		repAfter, err := daemon.Status(paths)
		Expect(err).NotTo(HaveOccurred())
		Expect(repAfter.ServiceState).To(Equal("stopped"))

		// Fake hc process must still be alive (signal 0 succeeds).
		Expect(syscall.Kill(hcProc.Process.Pid, 0)).To(Succeed())
	})
})
