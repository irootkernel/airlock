package security

import (
	"sort"
	"sync"
	"time"
)

// Timer abstracts a cancelable scheduled callback.
type Timer interface {
	Stop() bool
}

// Clock abstracts wall-clock reads and timer scheduling so 5-minute step-up TTL expiration
// and immediate stream revocation are tested deterministically without time.Sleep (AQTEST-004, AQTEST-013).
type Clock interface {
	Now() time.Time
	AfterFunc(d time.Duration, fn func()) Timer
}

// RealClock delegates to the Go standard time package.
type RealClock struct{}

// Now returns time.Now().
func (RealClock) Now() time.Time {
	return time.Now()
}

// AfterFunc schedules fn after d using time.AfterFunc.
func (RealClock) AfterFunc(d time.Duration, fn func()) Timer {
	return time.AfterFunc(d, fn)
}

type manualTimer struct {
	clock    *ManualClock
	id       uint64
	deadline time.Time
	fn       func()
	stopped  bool
	fired    bool
}

func (t *manualTimer) Stop() bool {
	return t.clock.stopTimer(t.id)
}

// ManualClock is a thread-safe deterministic virtual clock for unit testing.
type ManualClock struct {
	mu     sync.Mutex
	now    time.Time
	nextID uint64
	timers map[uint64]*manualTimer
}

// NewManualClock returns a ManualClock initialized to initial.
func NewManualClock(initial time.Time) *ManualClock {
	return &ManualClock{
		now:    initial,
		timers: make(map[uint64]*manualTimer),
	}
}

// Now returns the virtual clock's current timestamp.
func (c *ManualClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// AfterFunc registers fn to fire when virtual time reaches Now() + d (or immediately if d <= 0).
func (c *ManualClock) AfterFunc(d time.Duration, fn func()) Timer {
	if d <= 0 {
		mt := &manualTimer{clock: c, fired: true}
		fn()
		return mt
	}
	c.mu.Lock()
	c.nextID++
	mt := &manualTimer{
		clock:    c,
		id:       c.nextID,
		deadline: c.now.Add(d),
		fn:       fn,
	}
	c.timers[mt.id] = mt
	c.mu.Unlock()
	return mt
}

func (c *ManualClock) stopTimer(id uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	mt, ok := c.timers[id]
	if !ok || mt.fired || mt.stopped {
		return false
	}
	mt.stopped = true
	delete(c.timers, id)
	return true
}

// Advance moves the virtual clock forward by d and synchronously executes all due timers in deadline order.
func (c *ManualClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	target := c.now
	c.mu.Unlock()

	for {
		c.mu.Lock()
		var due []*manualTimer
		for _, mt := range c.timers {
			if !mt.stopped && !mt.fired && !mt.deadline.After(target) {
				due = append(due, mt)
			}
		}
		if len(due) == 0 {
			c.mu.Unlock()
			return
		}
		sort.Slice(due, func(i, j int) bool {
			if due[i].deadline.Equal(due[j].deadline) {
				return due[i].id < due[j].id
			}
			return due[i].deadline.Before(due[j].deadline)
		})
		next := due[0]
		next.fired = true
		delete(c.timers, next.id)
		c.mu.Unlock()

		next.fn()
	}
}
