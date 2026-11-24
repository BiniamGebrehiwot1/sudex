package server

import (
	"context"
	"errors"
	"strings"
	"testing"

	"sudex/agent"
	"sudex/db"
	"sudex/norma/hook"
)

func (g *gateServer) releaseAfterTest(t *testing.T) {
	t.Cleanup(func() {
		g.s.setHalted(false)
		_, _ = g.m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingEmergencyStop)
	})
}

func TestEmergencyStop(t *testing.T) {
	g := newGateServer(t)
	g.releaseAfterTest(t)
	running, paused := g.newTask(t, db.TaskCreateOptions{}), g.newTask(t, db.TaskCreateOptions{})
	if _, err := g.s.applyTaskControl(paused, "pause"); err != nil {
		t.Fatal(err)
	}
	if code, body := g.do(t, "GET", "/api/emergency-stop", ""); code != 200 || body["active"] != false {
		t.Fatalf("before: %d %v", code, body)
	}
	// A task run, a chat turn and queued trigger runs are in flight.
	taskCtx := g.s.engine.execContextFor(context.Background(), running.ID)
	chatCtx, chatCancel := context.WithCancelCause(context.Background())
	g.s.chatMu.Lock()
	g.s.chatCancel["conv-stop-test"] = chatCancel
	g.s.chatMu.Unlock()
	g.s.queueMu.Lock()
	g.s.triggerQ["stop-test"] = []triggeredRun{{agentKey: "stop-test"}, {agentKey: "stop-test"}}
	g.s.queueMu.Unlock()

	code, body := g.do(t, "POST", "/api/emergency-stop", `{"reason":"client called"}`)
	if code != 200 || body["active"] != true || body["reason"] != "client called" || body["by"] != "sudex" {
		t.Fatalf("stop: %d %v", code, body)
	}
	if body["chats_stopped"] != float64(1) || body["triggers_dropped"] != float64(2) || body["problems"] != nil {
		t.Fatalf("stop: %v", body)
	}
	for name, ctx := range map[string]context.Context{"task": taskCtx, "chat": chatCtx} {
		if !errors.Is(context.Cause(ctx), agent.AbortEmergencyStop) {
			t.Errorf("%s context: %v", name, context.Cause(ctx))
		}
	}
	if !running.lifecycleSnapshot().Paused || !g.s.engine.IsPaused(running.ID) {
		t.Error("the running task is not paused")
	}

	// Nothing starts.
	for _, c := range []struct{ name, method, path, body string }{
		{"task", "POST", "/api/tasks", `{"description":"x","goal":"` + gateTestGoal + `"}`},
		{"task chat", "POST", "/api/chat?task=" + running.ID, `{"message":"go on"}`},
	} {
		if code, body := g.do(t, c.method, c.path, c.body); code != 423 {
			t.Errorf("%s while stopped: %d %v, want 423", c.name, code, body)
		}
	}
	if _, err := g.s.applyTaskControl(running, "resume"); err == nil || !strings.Contains(err.Error(), "emergency stop") {
		t.Errorf("resume while stopped: %v", err)
	}
	if err := g.s.engine.execContextFor(context.Background(), running.ID).Err(); err == nil {
		t.Error("a live execution context was handed out")
	}
	cancelled := g.s.ctx // the fixture's; a live one shows the stop's own cancel
	g.s.ctx = context.Background()
	late, cancelLate := g.s.conversationRunContext(1, "conv-late")
	g.s.ctx = cancelled
	defer cancelLate(nil)
	if !errors.Is(context.Cause(late), agent.AbortEmergencyStop) {
		t.Error("a conversation that started late is live")
	}
	g.s.StartTriggeredRun("stop-test", "t", "m", 0, false, "", "")
	g.s.queueMu.Lock()
	if n := len(g.s.triggerQ["stop-test"]); n != 0 {
		t.Errorf("%d trigger runs queued while stopped", n)
	}
	g.s.queueMu.Unlock()
	// No tool call passes, with or without a target, for workers and planners.
	for name, guard := range map[string]interface{ Hooks() *hook.Registry }{"worker": running.Guard, "planner": running.TargetGuard} {
		for _, tool := range []string{"Bash", "graph_overview"} {
			blocked, msg, _ := guard.Hooks().PreToolUse(context.Background(), tool, []byte(`{"command":"ls"}`))
			if !blocked || !strings.Contains(msg, "emergency stop") {
				t.Errorf("%s %s while stopped: blocked=%v %q", name, tool, blocked, msg)
			}
		}
	}

	// Repeating it is harmless, and an unreadable body does not prevent it.
	if code, body := g.do(t, "POST", "/api/emergency-stop", `{broken`); code != 200 || body["active"] != true {
		t.Fatalf("second stop: %d %v", code, body)
	}

	// Release unblocks, and starts nothing.
	if code, body := g.do(t, "POST", "/api/emergency-stop/release", ""); code != 200 || body["active"] != false {
		t.Fatalf("release: %d %v", code, body)
	}
	if !running.lifecycleSnapshot().Paused || !g.s.engine.IsPaused(running.ID) {
		t.Error("the release resumed a task")
	}
	if blocked, msg, _ := running.TargetGuard.Hooks().PreToolUse(context.Background(), "graph_overview", []byte(`{}`)); blocked {
		t.Errorf("still blocked after the release: %s", msg)
	}
	if _, err := g.s.applyTaskControl(running, "resume"); err != nil {
		t.Errorf("resume after the release: %v", err)
	}
}

// A restart does not lift the stop, and a task that was not stored as paused does
// not run again behind it.
func TestEmergencyStopSurvivesRestart(t *testing.T) {
	g := newGateServer(t)
	g.releaseAfterTest(t)
	g.s.engageStop("sudex", "restart")
	missed := g.newTask(t, db.TaskCreateOptions{}) // not paused in the database

	again := newGateServer(t)
	if !again.s.halted() || !again.m.interceptor.Halted() {
		t.Fatal("the stop did not survive the restart")
	}
	if code, body := again.do(t, "GET", "/api/emergency-stop", ""); code != 200 || body["active"] != true || body["reason"] != "restart" {
		t.Fatalf("state after restart: %d %v", code, body)
	}
	if task, ok := again.m.Task(missed.ID); !ok || !task.lifecycleSnapshot().Paused || !again.s.engine.IsPaused(missed.ID) {
		t.Fatal("a running task was restored behind the stop")
	}

	// A state that cannot be read counts as stopped.
	if err := g.m.pg.SetSetting(settingEmergencyStop, "{broken"); err != nil {
		t.Fatal(err)
	}
	if broken := newGateServer(t); !broken.s.halted() {
		t.Fatal("an unreadable state was read as released")
	}
	// And a released one does not stop the next start.
	if _, err := again.s.releaseStop("sudex"); err != nil {
		t.Fatal(err)
	}
	if fresh := newGateServer(t); fresh.s.halted() {
		t.Fatal("a released stop came back")
	}
}

func TestEmergencyStopNeedsAuth(t *testing.T) {
	g := newGateServer(t)
	g.releaseAfterTest(t)
	g.token = "wrong"
	for _, path := range []string{"/api/emergency-stop", "/api/emergency-stop/release"} {
		if code, _ := g.do(t, "POST", path, "{}"); code != 401 {
			t.Errorf("%s without a session: %d, want 401", path, code)
		}
	}
	if g.s.halted() {
		t.Error("an unauthenticated request stopped the platform")
	}
}
