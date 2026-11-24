// Added for sudex. See norma/README.md.

// Package runclock measures the wall-clock budget of one agent run. The clock can be
// paused while a tool call waits for a human, so that the wait is not charged to the
// agent: without that, a call approved late finds its budget spent and is interrupted
// the moment it starts.
package runclock

import (
	"context"
	"sync"
	"time"
)

// Clock is the budget of one run. The zero value is not usable; see Start.
type Clock struct {
	mu       sync.Mutex
	limit    time.Duration
	start    time.Time
	hard     time.Time // absolute end that no pause moves; zero = none
	waiting  int       // open pauses
	pausedAt time.Time
	paused   time.Duration
	timer    *time.Timer
	cancel   context.CancelFunc
	done     bool
	expired  bool
}

type clockKey struct{}

// Start begins a run of at most limit, and returns its clock, the context the run and
// its hooks use (it carries the clock), and the context its tools run under, which is
// cancelled when the budget is spent. hard, when not zero, ends the budget whatever was
// paused. stop releases the clock. limit must be positive.
func Start(ctx context.Context, limit time.Duration, hard time.Time) (c *Clock, runCtx, toolCtx context.Context, stop func()) {
	c = &Clock{limit: limit, start: time.Now(), hard: hard}
	runCtx = context.WithValue(ctx, clockKey{}, c)
	toolCtx, c.cancel = context.WithCancel(runCtx)
	c.mu.Lock()
	c.arm()
	c.mu.Unlock()
	return c, runCtx, toolCtx, c.stop
}

// Pause stops the clock of the run ctx belongs to until the returned function is
// called. Calls that wait at the same time share one pause. Without a clock it does
// nothing. Calling resume more than once is safe.
func Pause(ctx context.Context) (resume func()) {
	c, _ := ctx.Value(clockKey{}).(*Clock)
	if c == nil {
		return func() {}
	}
	c.mu.Lock()
	if c.waiting++; c.waiting == 1 {
		c.pausedAt = time.Now()
		c.arm()
	}
	c.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.waiting--; c.waiting == 0 {
				c.paused += time.Since(c.pausedAt)
				c.arm()
			}
		})
	}
}

// Expired reports whether the budget is spent.
func (c *Clock) Expired() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.expired || c.remaining() <= 0
}

// remaining is how long the run may still go on. While paused only the hard end counts.
func (c *Clock) remaining() time.Duration {
	left := c.limit - (time.Since(c.start) - c.paused)
	if c.waiting > 0 {
		left = c.limit // not running down
	}
	if !c.hard.IsZero() {
		if h := time.Until(c.hard); h < left || c.waiting > 0 {
			return h
		}
	}
	return left
}

// arm sets the timer to the end of the budget. Called with mu held.
func (c *Clock) arm() {
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	if c.done || c.expired || c.waiting > 0 && c.hard.IsZero() {
		return
	}
	c.timer = time.AfterFunc(max(c.remaining(), 0), c.fire)
}

func (c *Clock) fire() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done || c.expired {
		return
	}
	if c.waiting > 0 && c.hard.IsZero() || c.remaining() > 0 { // a pause won the race
		c.arm()
		return
	}
	c.expired = true
	c.cancel()
}

func (c *Clock) stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.done = true
	if c.timer != nil {
		c.timer.Stop()
	}
	c.cancel()
}
