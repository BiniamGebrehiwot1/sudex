package intercept

import (
	"context"
	"testing"
	"time"

	"sudex/db"
	"sudex/norma/runclock"
)

// The judge must not switch itself off when its settings cannot be read.
func TestJudgeSettingsUnreadable(t *testing.T) {
	open := func() (*Interceptor, *db.DB) {
		t.Helper()
		d := targetTestDB(t)
		ic := New(d)
		prior, err := ic.GetJudgeConfig()
		if err != nil {
			t.Fatal(err)
		}
		restore := targetTestDB(t)
		t.Cleanup(func() { _ = New(restore).SetJudgeConfig(prior) })
		return ic, d
	}
	set := func(ic *Interceptor, on bool) {
		t.Helper()
		if err := ic.SetJudgeConfig(JudgeConfig{Enabled: on, Mode: JudgeModeFreeform, FailAction: "allow", AskTimeoutAction: "allow"}); err != nil {
			t.Fatal(err)
		}
	}
	asks := func(what string, ic *Interceptor, want bool) {
		t.Helper()
		dec, ok := ic.Judge(context.Background(), "Bash", []byte(`{"command":"id"}`))
		if ok != want || want && (dec.Action != "ask" || !dec.TimeoutEnabled || dec.TimeoutAction != "deny" || dec.TimeoutSeconds <= 0) {
			t.Fatalf("%s: %+v %v", what, dec, ok)
		}
	}

	ic, d := open()
	set(ic, true)
	d.Close()
	asks("on, then unreadable", ic, true)
	if _, err := ic.GetJudgeConfig(); err == nil {
		t.Fatal("the settings page shows a configuration that could not be read")
	}
	// The question cannot even be recorded: the call is blocked.
	dec, _ := ic.Judge(context.Background(), "Bash", nil)
	if ic.HandleAsk(context.Background(), 0, dec, "Bash", []byte(`{}`)) {
		t.Fatal("a call passed with the database gone")
	}

	ic, d = open()
	set(ic, false)
	d.Close()
	asks("off, then unreadable", ic, false) // the operator's last word stands

	ic, d = open()
	fresh := New(d) // nothing read yet
	d.Close()
	asks("never read", fresh, true)
	_ = ic
}

// Waiting for a human pauses the run's clock, and the wait without one of its own
// follows the operator's setting.
func TestHandleAskPausesTheRunClock(t *testing.T) {
	d := targetTestDB(t)
	ic := New(d)
	c, run, _, stop := runclock.Start(context.Background(), 150*time.Millisecond, time.Time{})
	defer stop()
	start := time.Now()
	if ic.HandleAsk(run, 0, Decision{Action: "ask", TimeoutEnabled: true, TimeoutSeconds: 1, TimeoutAction: "deny"}, "Bash", []byte(`{}`)) {
		t.Fatal("allowed without a decision")
	}
	if time.Since(start) < time.Second || c.Expired() {
		t.Fatalf("the wait of %v was charged to the run", time.Since(start))
	}
}
