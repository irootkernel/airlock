package uds

import (
	"context"
	"sync"
	"time"

	"airlock/internal/herdr"
)

// WatchEvent represents an asynchronous delta broadcast to active pane.watch NDJSON subscribers.
type WatchEvent struct {
	Type           string               // "snapshot" | "output" | "status" | "close"
	PaneID         string               // target pane address
	PaneGeneration uint64               // target pane generation
	Lines          []string             // populated for generation-change "snapshot"
	Chunk          string               // non-empty for "output"
	OSC7501        *herdr.OSC7501Status // populated for "snapshot" / "status"
	Takeover       *herdr.TakeoverState // populated for "status"
}

// PollPaneFunc fetches the latest snapshot for paneID on behalf of a single shared per-pane poller.
type PollPaneFunc func(ctx context.Context, paneID string) (herdr.PaneSummary, []string, error)

// WatchSeed supplies initial observed pane state when starting a coalesced per-pane poller.
type WatchSeed struct {
	Pane  herdr.PaneSummary
	Lines []string
}

type activePanePoller struct {
	cancel context.CancelFunc
}

// WatchHub fans out non-blocking pane output and status transitions to read-only pane.watch streams,
// running at most ONE shared upstream poller per watched pane regardless of concurrent subscriber count.
type WatchHub struct {
	mu           sync.Mutex
	nextSubID    uint64
	subscribers  map[string]map[uint64]chan WatchEvent
	pollers      map[string]*activePanePoller
	pollInterval time.Duration
	pollFn       PollPaneFunc
	closed       bool
	wg           sync.WaitGroup
}

// NewWatchHub creates a read-only pane.watch broadcast and coalesced-polling hub.
func NewWatchHub() *WatchHub {
	return &WatchHub{
		subscribers: make(map[string]map[uint64]chan WatchEvent),
		pollers:     make(map[string]*activePanePoller),
	}
}

// ConfigurePoller installs the upstream pane snapshot callback and interval used for coalesced per-pane polling.
func (h *WatchHub) ConfigurePoller(interval time.Duration, fn PollPaneFunc) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.pollInterval = interval
	h.pollFn = fn
}

// Subscribe registers a buffered event channel for paneID without initial seed state.
func (h *WatchHub) Subscribe(paneID string) (<-chan WatchEvent, func()) {
	return h.SubscribeWithSeed(paneID, nil)
}

// SubscribeWithSeed registers a buffered event channel for paneID and starts the shared per-pane poller
// if this is the first active subscriber on paneID.
func (h *WatchHub) SubscribeWithSeed(paneID string, seed *WatchSeed) (<-chan WatchEvent, func()) {
	ch := make(chan WatchEvent, 32)
	h.mu.Lock()
	if h.closed {
		close(ch)
		h.mu.Unlock()
		return ch, func() {}
	}
	h.nextSubID++
	subID := h.nextSubID
	if h.subscribers[paneID] == nil {
		h.subscribers[paneID] = make(map[uint64]chan WatchEvent)
	}
	h.subscribers[paneID][subID] = ch

	if _, running := h.pollers[paneID]; !running && h.pollFn != nil && h.pollInterval > 0 {
		pollCtx, cancel := context.WithCancel(context.Background())
		h.pollers[paneID] = &activePanePoller{cancel: cancel}
		interval := h.pollInterval
		fn := h.pollFn
		var seedCopy *WatchSeed
		if seed != nil {
			cp := *seed
			cp.Lines = append([]string(nil), seed.Lines...)
			seedCopy = &cp
		}
		h.wg.Add(1)
		go func() {
			defer h.wg.Done()
			h.runCoalescedPoller(pollCtx, paneID, interval, fn, seedCopy)
		}()
	}
	h.mu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			h.mu.Lock()
			if subs, ok := h.subscribers[paneID]; ok {
				delete(subs, subID)
				if len(subs) == 0 {
					delete(h.subscribers, paneID)
					if poller, pOK := h.pollers[paneID]; pOK {
						poller.cancel()
						delete(h.pollers, paneID)
					}
				}
			}
			h.mu.Unlock()
		})
	}
	return ch, unsub
}

func (h *WatchHub) runCoalescedPoller(
	ctx context.Context,
	paneID string,
	interval time.Duration,
	pollFn PollPaneFunc,
	seed *WatchSeed,
) {
	var (
		initialized  bool
		lastGen      uint64
		lastLines    []string
		lastOSC      herdr.OSC7501Status
		lastTakeover herdr.TakeoverState
	)
	if seed != nil {
		initialized = true
		lastGen = seed.Pane.PaneGeneration
		lastLines = seed.Lines
		lastOSC = seed.Pane.OSC7501
		lastTakeover = seed.Pane.Takeover
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			curPane, curLines, err := pollFn(ctx, paneID)
			if err != nil {
				if ctx.Err() == nil {
					h.Broadcast(WatchEvent{
						Type:   "close",
						PaneID: paneID,
					})
				}
				return
			}

			if !initialized {
				initialized = true
				lastGen = curPane.PaneGeneration
				lastLines = curLines
				lastOSC = curPane.OSC7501
				lastTakeover = curPane.Takeover
				continue
			}

			if curPane.PaneGeneration != lastGen {
				lastGen = curPane.PaneGeneration
				lastLines = curLines
				lastOSC = curPane.OSC7501
				lastTakeover = curPane.Takeover
				oscCopy := curPane.OSC7501
				h.Broadcast(WatchEvent{
					Type:           "snapshot",
					PaneID:         curPane.PaneID,
					PaneGeneration: curPane.PaneGeneration,
					Lines:          append([]string(nil), curLines...),
					OSC7501:        &oscCopy,
				})
				continue
			}

			if delta, changed := computeLineDelta(lastLines, curLines); changed && delta != "" {
				lastLines = curLines
				h.Broadcast(WatchEvent{
					Type:           "output",
					PaneID:         curPane.PaneID,
					PaneGeneration: curPane.PaneGeneration,
					Chunk:          delta,
				})
			}

			if !equalOSC(lastOSC, curPane.OSC7501) || !equalTakeover(lastTakeover, curPane.Takeover) {
				lastOSC = curPane.OSC7501
				lastTakeover = curPane.Takeover
				oscCopy := curPane.OSC7501
				tkCopy := curPane.Takeover
				h.Broadcast(WatchEvent{
					Type:           "status",
					PaneID:         curPane.PaneID,
					PaneGeneration: curPane.PaneGeneration,
					OSC7501:        &oscCopy,
					Takeover:       &tkCopy,
				})
			}
		}
	}
}

// Broadcast delivers ev to all current subscribers of ev.PaneID without blocking slow readers.
func (h *WatchHub) Broadcast(ev WatchEvent) {
	h.mu.Lock()
	subsMap := h.subscribers[ev.PaneID]
	targets := make([]chan WatchEvent, 0, len(subsMap))
	for _, ch := range subsMap {
		targets = append(targets, ch)
	}
	h.mu.Unlock()

	for _, ch := range targets {
		select {
		case ch <- ev:
		default:
		}
	}
}

// Close cancels all active per-pane pollers and waits for clean goroutine termination.
func (h *WatchHub) Close() {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.closed = true
	for paneID, poller := range h.pollers {
		poller.cancel()
		delete(h.pollers, paneID)
	}
	h.mu.Unlock()
	h.wg.Wait()
}
