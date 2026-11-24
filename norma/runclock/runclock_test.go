// Added for sudex. See norma/README.md.

package runclock

import (
	"context"
	"sync"
	"testing"
	"time"
)

func ended(ctx context.Context, within time.Duration) bool {
	select {
	case <-ctx.Done():
		return true
	case <-time.After(within):
		return false
	}
}

func TestBudgetEndsTheToolsNotTheRun(t *testing.T) {
	c, run, tool, stop := Start(context.Background(), 60*time.Millisecond, time.Time{})
	defer stop()
	if c.Expired() || ended(tool, 10*time.Millisecond) {
		t.Fatal("expired early")
	}
	if !ended(tool, time.Second) || !c.Expired() {
		t.Fatal("did not expire")
	}
	if run.Err() != nil {
		t.Fatal("the run's own context was cancelled")
	}
}

func TestPauseIsNotCharged(t *testing.T) {
	c, run, tool, stop := Start(context.Background(), 150*time.Millisecond, time.Time{})
	defer stop()
	first, second := Pause(run), Pause(run) // two calls wait at once
	time.Sleep(100 * time.Millisecond)
	first()
	first() // twice is safe
	if ended(tool, 200*time.Millisecond) || c.Expired() {
		t.Fatal("the budget ran down while a call was still waiting")
	}
	second()
	if ended(tool, 60*time.Millisecond) {
		t.Fatal("the wait was charged to the run")
	}
	if !ended(tool, time.Second) || !c.Expired() {
		t.Fatal("the clock did not go on after the wait")
	}
}

func TestHardEndIsNotMoved(t *testing.T) {
	c, run, tool, stop := Start(context.Background(), time.Hour, time.Now().Add(80*time.Millisecond))
	defer stop()
	resume := Pause(run)
	defer resume()
	if !ended(tool, time.Second) || !c.Expired() {
		t.Fatal("a pause moved the hard end")
	}
	// A pause after the end brings nothing back.
	Pause(run)()
	if !c.Expired() {
		t.Fatal("revived")
	}
}

func TestParentAndStop(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	c, run, tool, stop := Start(parent, time.Hour, time.Time{})
	cancel()
	if !ended(run, time.Second) || !ended(tool, time.Second) || c.Expired() {
		t.Fatal("a cancelled parent is not an expired budget")
	}
	stop()
	stop()
	Pause(context.Background())() // no clock
}

func TestConcurrentPauses(t *testing.T) {
	c, run, _, stop := Start(context.Background(), time.Minute, time.Time{})
	defer stop()
	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resume := Pause(run)
			time.Sleep(time.Millisecond)
			resume()
			_ = c.Expired()
		}()
	}
	wg.Wait()
	if c.waiting != 0 || c.Expired() {
		t.Fatal(c.waiting)
	}
}
