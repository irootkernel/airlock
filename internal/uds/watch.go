package uds

import (
	"sync"

	"airlock/internal/herdr"
)

// WatchEvent represents an asynchronous delta broadcast to active pane.watch NDJSON subscribers.
type WatchEvent struct {
	Type           string               // "output" | "status"
	PaneID         string               // target pane address
	PaneGeneration uint64               // target pane generation
	Chunk          string               // non-empty for "output"
	OSC7501        *herdr.OSC7501Status // populated for "status"
	Takeover       *herdr.TakeoverState // populated for "status"
}

// WatchHub fans out non-blocking pane output and status transitions to read-only pane.watch streams.
type WatchHub struct {
	mu          sync.Mutex
	nextSubID   uint64
	subscribers map[string]map[uint64]chan WatchEvent
}

// NewWatchHub creates a read-only pane.watch broadcast hub.
func NewWatchHub() *WatchHub {
	return &WatchHub{
		subscribers: make(map[string]map[uint64]chan WatchEvent),
	}
}

// Subscribe registers a buffered event channel for paneID and returns an idempotent unsubscribe closure.
func (h *WatchHub) Subscribe(paneID string) (<-chan WatchEvent, func()) {
	ch := make(chan WatchEvent, 32)
	h.mu.Lock()
	h.nextSubID++
	subID := h.nextSubID
	if h.subscribers[paneID] == nil {
		h.subscribers[paneID] = make(map[uint64]chan WatchEvent)
	}
	h.subscribers[paneID][subID] = ch
	h.mu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			h.mu.Lock()
			if subs, ok := h.subscribers[paneID]; ok {
				delete(subs, subID)
				if len(subs) == 0 {
					delete(h.subscribers, paneID)
				}
			}
			h.mu.Unlock()
		})
	}
	return ch, unsub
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
