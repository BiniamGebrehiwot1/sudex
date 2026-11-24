// Added for sudex. See norma/README.md.

package harness

import (
	"context"
	"testing"
	"time"

	"sudex/norma/llm"
	"sudex/norma/permission"
	"sudex/norma/runclock"
	"sudex/norma/tool"
)

// waitingHooks holds every call for a while, as an approval does.
type waitingHooks struct {
	wait  time.Duration
	pause bool
}

func (h waitingHooks) PreToolUse(ctx context.Context, _ string, _ []byte) (bool, string, []byte) {
	if h.pause {
		defer runclock.Pause(ctx)()
	}
	time.Sleep(h.wait)
	return false, "", nil
}

func (h waitingHooks) Stop(context.Context, []llm.Message) (bool, []string, string) {
	return false, nil, ""
}

func (h waitingHooks) PostToolUse(context.Context, string, []byte, []byte, bool) {}

// A call that is approved after the run's budget would have ended still runs, and the
// run goes on: the wait for a human is not charged to it. Without the pause the same
// call is interrupted the moment it is approved.
func TestApprovalWaitIsNotChargedToTheRun(t *testing.T) {
	run := func(pause bool, hard time.Time) (TerminalReason, int) {
		m := &scriptedModel{turns: [][]llm.StreamEvent{
			toolTurn("s1", "sleep", `{"seconds":1}`),
			textTurn("done"),
			textTurn("settled"),
		}}
		term := drainWithCtx(t, context.Background(), QueryInput{
			Messages: []llm.Message{llm.UserText("go")}, Tools: tool.NewRegistry(tool.NewSleep()), PermissionMode: permission.ModeBypass,
			WorkingDir: t.TempDir(), MaxDuration: 1500 * time.Millisecond, HardDeadline: hard,
			Hooks: waitingHooks{wait: 2 * time.Second, pause: pause},
		}, QueryDeps{CallModel: m.call})
		return term.Reason, m.calls
	}
	if reason, calls := run(true, time.Time{}); reason != ReasonCompleted || calls != 2 {
		t.Fatalf("paused: reason=%v after %d model calls, want the run to complete", reason, calls)
	}
	if reason, _ := run(false, time.Time{}); reason != ReasonTimeout {
		t.Fatalf("control, not paused: reason=%v, want ReasonTimeout", reason)
	}
	// A task deadline is not moved by the wait.
	if reason, _ := run(true, time.Now().Add(500*time.Millisecond)); reason != ReasonTimeout {
		t.Fatalf("hard deadline: reason=%v, want ReasonTimeout", reason)
	}
}
