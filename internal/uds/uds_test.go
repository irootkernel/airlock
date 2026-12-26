package uds_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"airlock/internal/config"
	"airlock/internal/herdr"
	"airlock/internal/uds"
)

func TestUDSGinkgoSuite(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "Internal UDS Protocol Suite")
}

type syncStreamRecorder struct {
	mu     sync.Mutex
	hdr    http.Header
	status int
	buf    bytes.Buffer
}

func newSyncStreamRecorder() *syncStreamRecorder {
	return &syncStreamRecorder{hdr: make(http.Header)}
}

func (r *syncStreamRecorder) Header() http.Header {
	return r.hdr
}

func (r *syncStreamRecorder) WriteHeader(code int) {
	r.mu.Lock()
	if r.status == 0 {
		r.status = code
	}
	r.mu.Unlock()
}

func (r *syncStreamRecorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.buf.Write(p)
}

func (r *syncStreamRecorder) Flush() {}

func (r *syncStreamRecorder) BodyString() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.String()
}

type memHerdrClient struct {
	mu          sync.Mutex
	running     bool
	core        herdr.CoreInfo
	sessions    map[string]herdr.CoreInfo
	terminals   map[string][]herdr.RawTerminal
	lines       map[string][]string
	readCalls   atomic.Int64
	statusCalls atomic.Int64
}

func (m *memHerdrClient) ensureMaps() {
	if m.sessions == nil {
		m.sessions = make(map[string]herdr.CoreInfo)
	}
	if m.terminals == nil {
		m.terminals = make(map[string][]herdr.RawTerminal)
	}
	if m.lines == nil {
		m.lines = make(map[string][]string)
	}
}

func (m *memHerdrClient) sessionCoreLocked(sessionName string) (herdr.CoreInfo, bool) {
	if !m.running {
		return herdr.CoreInfo{}, false
	}
	if len(m.sessions) > 0 {
		info, ok := m.sessions[sessionName]
		return info, ok
	}
	if sessionName == "default" {
		return m.core, true
	}
	return herdr.CoreInfo{}, false
}

func (m *memHerdrClient) DiscoverSessions(context.Context) ([]herdr.DiscoveredSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.running {
		return []herdr.DiscoveredSession{{
			SessionName: "default",
			SessionID:   "core:default",
			State:       "stopped",
			IsDefault:   true,
			Deletable:   false,
		}}, nil
	}
	if len(m.sessions) > 0 {
		out := make([]herdr.DiscoveredSession, 0, len(m.sessions)+1)
		seenDefault := false
		for name, info := range m.sessions {
			if name == "default" {
				seenDefault = true
			}
			out = append(out, herdr.DiscoveredSession{
				SessionName:    name,
				SessionID:      herdr.FormatSessionID(herdr.RuntimeCore, name),
				State:          "running",
				IsDefault:      name == "default",
				Deletable:      name != "default",
				CoreID:         info.ID,
				PID:            info.PID,
				Version:        info.Version,
				LivePanes:      len(m.terminals[name]),
				LivePanesKnown: true,
				TotalPanes:     len(m.terminals[name]),
			})
		}
		if !seenDefault {
			out = append([]herdr.DiscoveredSession{{
				SessionName: "default",
				SessionID:   "core:default",
				State:       "stopped",
				IsDefault:   true,
				Deletable:   false,
			}}, out...)
		}
		return out, nil
	}
	return []herdr.DiscoveredSession{{
		SessionName:    "default",
		SessionID:      "core:default",
		State:          "running",
		IsDefault:      true,
		Deletable:      false,
		CoreID:         m.core.ID,
		PID:            m.core.PID,
		Version:        m.core.Version,
		LivePanes:      len(m.terminals["default"]),
		LivePanesKnown: true,
		TotalPanes:     len(m.terminals["default"]),
	}}, nil
}

func (m *memHerdrClient) ServerStatus(_ context.Context, sessionName string) (herdr.CoreInfo, error) {
	m.statusCalls.Add(1)
	m.mu.Lock()
	defer m.mu.Unlock()
	info, ok := m.sessionCoreLocked(sessionName)
	if !ok {
		return herdr.CoreInfo{}, herdr.ErrUnavailable
	}
	return info, nil
}

func (m *memHerdrClient) ListTerminals(_ context.Context, sessionName string) ([]herdr.RawTerminal, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sessionCoreLocked(sessionName); !ok {
		return nil, herdr.ErrUnavailable
	}
	src := m.terminals[sessionName]
	out := make([]herdr.RawTerminal, len(src))
	copy(out, src)
	return out, nil
}

func (m *memHerdrClient) GetTerminal(_ context.Context, sessionName, addr string) (herdr.RawTerminal, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sessionCoreLocked(sessionName); !ok {
		return herdr.RawTerminal{}, herdr.ErrUnavailable
	}
	for _, t := range m.terminals[sessionName] {
		if t.Address == addr {
			return t, nil
		}
	}
	return herdr.RawTerminal{}, herdr.ErrPaneNotFound
}

func (m *memHerdrClient) ReadScrollback(_ context.Context, _, addr string, maxLines int) ([]string, error) {
	m.readCalls.Add(1)
	m.mu.Lock()
	defer m.mu.Unlock()
	src, ok := m.lines[addr]
	if !ok {
		return nil, herdr.ErrPaneNotFound
	}
	out := append([]string(nil), src...)
	if len(out) > maxLines {
		out = out[len(out)-maxLines:]
	}
	return out, nil
}

func (m *memHerdrClient) AppendLine(addr, line string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureMaps()
	m.lines[addr] = append(m.lines[addr], line)
}

func (m *memHerdrClient) SendInput(context.Context, string, string, []byte) error        { return nil }
func (m *memHerdrClient) ResizeTerminal(context.Context, string, string, int, int) error { return nil }

type emptyGitResolver struct{}

func (emptyGitResolver) ResolveGitRefs(context.Context, string) []string { return nil }

var _ = Describe("Gul Rev 1.7.0 I1/I2/I3 UDS protocol handlers (in-memory)", func() {
	It("matches the 2 official Gul §9.1 AQCB single-file and multi-file digest golden vectors", func() {
		single, err := uds.ComputeAQCBDigest("entry.json", map[string][]byte{
			"entry.json": []byte("{}"),
		})
		Expect(err).NotTo(HaveOccurred())
		Expect(single).To(Equal("sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"))

		multi, err := uds.ComputeAQCBDigest("a", map[string][]byte{
			"a": []byte(`{"$ref":"b"}`),
			"b": []byte("{}"),
		})
		Expect(err).NotTo(HaveOccurred())
		Expect(multi).To(Equal("sha256:c66d071d7daa6365409cf185405b8fe39b8abe8e87ce904cd3e470ef543dd01e"))
	})

	It("serves normative /aquarium/v1/describe and closed-enum /aquarium/v1/operations", func() {
		srv := uds.NewServer(uds.ServerOptions{
			ToolVersion:   "0.1.0",
			InstanceID:    "550e8400-e29b-41d4-a716-446655440000",
			InitialConfig: config.DefaultConfig(),
		})
		defer func() { _ = srv.Close() }()

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://localhost/aquarium/v1/describe", nil)
		srv.ServeHTTP(rec, req)
		Expect(rec.Code).To(Equal(http.StatusOK))

		var desc map[string]any
		Expect(json.Unmarshal(rec.Body.Bytes(), &desc)).To(Succeed())
		Expect(desc["schema"]).To(Equal("aquarium.describe/v1"))
		Expect(desc["tool"]).To(Equal("airlock"))
		Expect(desc["tool_version"]).To(Equal("v0.1.0"))
		Expect(desc["peer_check"]).To(Equal("uid"))
		Expect(desc["manifest"]).To(Equal("/aquarium/v1/operations"))
		Expect(desc["capabilities"]).To(ContainElement("herdr-core-sessions"))
		Expect(desc["capabilities"]).NotTo(ContainElement("herdr-dual-runtime"))

		recOps := httptest.NewRecorder()
		reqOps := httptest.NewRequest(http.MethodGet, "http://localhost/aquarium/v1/operations", nil)
		srv.ServeHTTP(recOps, reqOps)
		Expect(recOps.Code).To(Equal(http.StatusOK))

		var ops struct {
			Schema     string `json:"schema"`
			Operations []struct {
				ID     string `json:"id"`
				Class  string `json:"class"`
				Remote bool   `json:"remote"`
			} `json:"operations"`
			Errors []struct {
				Code        string `json:"code"`
				ActionClass string `json:"action_class"`
			} `json:"errors"`
		}
		Expect(json.Unmarshal(recOps.Body.Bytes(), &ops)).To(Succeed())
		Expect(ops.Schema).To(Equal("aquarium.operation-manifest/v1"))
		Expect(ops.Operations).To(HaveLen(13))
		Expect(ops.Errors).To(HaveLen(16))

		allowedClasses := map[string]bool{
			"read": true, "read_with_effect": true, "action": true,
			"destructive": true, "admin_config": true, "local_only": true,
		}
		opClasses := make(map[string]string, len(ops.Operations))
		for _, op := range ops.Operations {
			Expect(allowedClasses[op.Class]).To(BeTrue(), "unexpected operation class %q on %s", op.Class, op.ID)
			Expect(op.Remote).To(BeFalse())
			opClasses[op.ID] = op.Class
		}
		Expect(opClasses["session.create"]).To(Equal("action"))
		Expect(opClasses["session.delete"]).To(Equal("destructive"))

		allowedActionClasses := map[string]bool{
			"empty": true, "retry": true, "refresh": true, "reconcile": true,
			"fix_request": true, "denied": true, "unavailable": true,
			"target_missing": true, "target_incompatible": true, "incompatible": true, "operator_repair": true,
		}
		errCodes := make(map[string]bool, len(ops.Errors))
		for _, e := range ops.Errors {
			Expect(allowedActionClasses[e.ActionClass]).To(BeTrue(), "unexpected action_class %q on %s", e.ActionClass, e.Code)
			errCodes[e.Code] = true
		}
		for _, wantCode := range []string{"DEFAULT_SESSION_PROTECTED", "SESSION_ALREADY_RUNNING", "SESSION_NOT_EMPTY", "SESSION_STOPPED", "AUDIT_WRITE_FAILED"} {
			Expect(errCodes[wantCode]).To(BeTrue(), "missing error code %q", wantCode)
		}
	})

	It("enforces I2 Aquarium-* headers, REMOTE_TERMINAL_DISABLED default, sessions/panes endpoints, and bounded NDJSON pane.watch", func() {
		fixedNow := time.Date(2026, 12, 23, 2, 0, 0, 0, time.UTC)
		hcClient := &memHerdrClient{
			running: true,
			core:    herdr.CoreInfo{ID: "core_default", PID: 987, Version: "0.1.23"},
			terminals: map[string][]herdr.RawTerminal{
				"default": {
					{
						Address:          "t3",
						Name:             "worker-1",
						State:            "live",
						CreatedMs:        1798000000000,
						ProgramStartedMs: 1798000000500,
						Cwd:              "/Users/example/src/project",
						Status:           &herdr.RawStatus{State: "blocked", Kind: "permission", App: "claude"},
					},
				},
			},
			lines: map[string][]string{
				"t3": {"line-1", "line-2", "line-3"},
			},
		}
		bridge := herdr.NewBridge(hcClient, emptyGitResolver{}, func(p string) (string, error) { return p, nil }, func() time.Time { return fixedNow })
		hub := uds.NewWatchHub()

		srv := uds.NewServer(uds.ServerOptions{
			ToolVersion:       "0.1.0",
			InstanceID:        "550e8400-e29b-41d4-a716-446655440000",
			InitialConfig:     config.DefaultConfig(),
			Bridge:            bridge,
			WatchHub:          hub,
			Now:               func() time.Time { return fixedNow },
			KeepaliveInterval: 10 * time.Hour,
			PollInterval:      10 * time.Hour,
		})
		defer func() { _ = srv.Close() }()

		recRemote := httptest.NewRecorder()
		reqRemote := httptest.NewRequest(http.MethodGet, "http://localhost/api/v1/sessions", nil)
		reqRemote.Header.Set("Aquarium-Origin", "remote")
		reqRemote.Header.Set("Aquarium-Request-Id", "req_custom_12345678")
		srv.ServeHTTP(recRemote, reqRemote)
		Expect(recRemote.Code).To(Equal(http.StatusForbidden))
		Expect(recRemote.Body.String()).To(ContainSubstring(`"REMOTE_TERMINAL_DISABLED"`))
		Expect(recRemote.Body.String()).To(ContainSubstring(`"req_custom_12345678"`))

		recDup := httptest.NewRecorder()
		reqDup := httptest.NewRequest(http.MethodGet, "http://localhost/api/v1/sessions", nil)
		reqDup.Header.Add("Aquarium-Origin", "local")
		reqDup.Header.Add("Aquarium-Origin", "local")
		srv.ServeHTTP(recDup, reqDup)
		Expect(recDup.Code).To(Equal(http.StatusBadRequest))
		Expect(recDup.Body.String()).To(ContainSubstring(`"INVALID_REQUEST"`))

		recPanes := httptest.NewRecorder()
		reqPanes := httptest.NewRequest(http.MethodGet, "http://localhost/api/v1/panes?state=blocked", nil)
		reqPanes.Header.Set("Aquarium-Origin", "local")
		reqPanes.Header.Set("Aquarium-Passive-Read", "1")
		srv.ServeHTTP(recPanes, reqPanes)
		Expect(recPanes.Code).To(Equal(http.StatusOK))
		Expect(recPanes.Body.String()).To(ContainSubstring(`"pane_id":"core:default:t3"`))

		watchCtx, cancelWatch := context.WithCancel(context.Background())
		reqWatch := httptest.NewRequest(http.MethodGet, "http://localhost/api/v1/panes/core:default:t3/watch?tail_lines=2", nil).WithContext(watchCtx)
		recWatch := newSyncStreamRecorder()

		doneCh := make(chan struct{})
		go func() {
			srv.ServeHTTP(recWatch, reqWatch)
			close(doneCh)
		}()

		Eventually(func() int {
			return strings.Count(recWatch.BodyString(), "\n")
		}).Should(BeNumerically(">=", 1))

		hub.Broadcast(uds.WatchEvent{
			Type:           "output",
			PaneID:         "core:default:t3",
			PaneGeneration: herdr.ComputeCorePaneGeneration("core_default", "t3", 1798000000000, 1798000000500),
			Chunk:          "delta-line\n",
		})

		Eventually(func() int {
			return strings.Count(recWatch.BodyString(), "\n")
		}).Should(BeNumerically(">=", 2))

		cancelWatch()
		<-doneCh

		scanner := bufio.NewScanner(strings.NewReader(recWatch.BodyString()))
		Expect(scanner.Scan()).To(BeTrue())
		var frame1 struct {
			Type  string   `json:"type"`
			Seq   uint64   `json:"seq"`
			Lines []string `json:"lines"`
		}
		Expect(json.Unmarshal(scanner.Bytes(), &frame1)).To(Succeed())
		Expect(frame1.Type).To(Equal("snapshot"))
		Expect(frame1.Seq).To(Equal(uint64(1)))
		Expect(frame1.Lines).To(Equal([]string{"line-2", "line-3"}))

		Expect(scanner.Scan()).To(BeTrue())
		var frame2 struct {
			Type  string `json:"type"`
			Seq   uint64 `json:"seq"`
			Chunk string `json:"chunk"`
		}
		Expect(json.Unmarshal(scanner.Bytes(), &frame2)).To(Succeed())
		Expect(frame2.Type).To(Equal("output"))
		Expect(frame2.Seq).To(Equal(uint64(2)))
		Expect(frame2.Chunk).To(Equal("delta-line\n"))
	})

	It("coalesces upstream pane polling across N concurrent pane.watch subscribers and stops polling when the last watcher disconnects", func() {
		fixedNow := time.Date(2026, 12, 23, 2, 0, 0, 0, time.UTC)
		hcClient := &memHerdrClient{
			running: true,
			core:    herdr.CoreInfo{ID: "core_default", PID: 987, Version: "0.1.23"},
			terminals: map[string][]herdr.RawTerminal{
				"default": {
					{
						Address:          "t3",
						Name:             "worker-1",
						State:            "live",
						CreatedMs:        1798000000000,
						ProgramStartedMs: 1798000000500,
						Cwd:              "/Users/example/src/project",
					},
				},
			},
			lines: map[string][]string{
				"t3": {"boot-line"},
			},
		}
		bridge := herdr.NewBridge(hcClient, emptyGitResolver{}, func(p string) (string, error) { return p, nil }, func() time.Time { return fixedNow })

		srv := uds.NewServer(uds.ServerOptions{
			ToolVersion:       "0.1.0",
			InstanceID:        "550e8400-e29b-41d4-a716-446655440000",
			InitialConfig:     config.DefaultConfig(),
			Bridge:            bridge,
			Now:               func() time.Time { return fixedNow },
			KeepaliveInterval: 10 * time.Hour,
			PollInterval:      25 * time.Millisecond,
		})
		defer func() { _ = srv.Close() }()

		const watchers = 5
		ctxs := make([]context.Context, watchers)
		cancels := make([]context.CancelFunc, watchers)
		recs := make([]*syncStreamRecorder, watchers)
		var wg sync.WaitGroup

		for i := range watchers {
			ctxs[i], cancels[i] = context.WithCancel(context.Background())
			recs[i] = newSyncStreamRecorder()
			req := httptest.NewRequest(http.MethodGet, "http://localhost/api/v1/panes/core:default:t3/watch", nil).WithContext(ctxs[i])
			wg.Add(1)
			go func(idx int, r *http.Request) {
				defer wg.Done()
				srv.ServeHTTP(recs[idx], r)
			}(i, req)
		}

		for i := range watchers {
			idx := i
			Eventually(func() int {
				return strings.Count(recs[idx].BodyString(), "\n")
			}).Should(BeNumerically(">=", 1))
		}

		hcClient.AppendLine("t3", "shared-fanout-line")
		for i := range watchers {
			idx := i
			Eventually(func() string {
				return recs[idx].BodyString()
			}).Should(ContainSubstring("shared-fanout-line"))
		}

		for i := range watchers {
			cancels[i]()
		}
		wg.Wait()

		callsAfterStop := hcClient.readCalls.Load()
		Consistently(func() int64 {
			return hcClient.readCalls.Load()
		}, 80*time.Millisecond, 20*time.Millisecond).Should(Equal(callsAfterStop))
	})
})
