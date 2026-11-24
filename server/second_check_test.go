package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"sudex/db"
	"sudex/intercept"
	"sudex/norma/llm"
)

func TestSecondCheckConfigOverHTTP(t *testing.T) {
	g := newGateServer(t)
	t.Cleanup(func() { _, _ = g.m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingSecondCheck) })
	code, body := g.do(t, "GET", "/api/second-check", "")
	if code != 200 || body["enabled"] != false || body["daily_limit"] != float64(secondCheckDefaultLimit) || fmt.Sprint(body["severities"]) != "[critical high]" {
		t.Fatalf("default: %d %v", code, body)
	}
	if body["unavailable"] == nil {
		t.Fatal("no model is configured, and the card does not say so")
	}
	for _, bad := range []string{`{`, `{"enabled":true,"severities":[],"daily_limit":5}`, `{"enabled":true,"severities":["huge"],"daily_limit":5}`,
		`{"enabled":true,"severities":["high"],"daily_limit":0}`, `{"enabled":true,"severities":["high"],"daily_limit":201}`} {
		if code, body := g.do(t, "PUT", "/api/second-check", bad); code != 400 {
			t.Errorf("%s: %d %v", bad, code, body)
		}
	}
	code, body = g.do(t, "PUT", "/api/second-check", `{"enabled":true,"severities":["high","high"],"daily_limit":3}`)
	if code != 200 || body["enabled"] != true || fmt.Sprint(body["severities"]) != "[high]" {
		t.Fatalf("on: %d %v", code, body)
	}
	since, err := time.Parse(time.RFC3339, fmt.Sprint(body["since"]))
	if err != nil || time.Since(since) > time.Minute {
		t.Fatalf("since = %v (%v): the backlog would be checked", body["since"], err)
	}
	// Changing the limit does not move the start.
	if _, body := g.do(t, "PUT", "/api/second-check", `{"enabled":true,"severities":["high"],"daily_limit":4}`); body["since"] != since.Format(time.RFC3339Nano) && !strings.HasPrefix(fmt.Sprint(body["since"]), since.Format("2006-01-02T15:04:05")) {
		t.Fatalf("since moved: %v", body["since"])
	}
	// No model: nothing starts, and the findings stay due.
	if err := g.s.secondCheckOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	// A configuration that cannot be read is off.
	if err := g.m.pg.SetSetting(settingSecondCheck, "{broken"); err != nil {
		t.Fatal(err)
	}
	if c, err := g.s.secondCheckConfig(); err == nil || c.Enabled {
		t.Fatalf("%+v %v", c, err)
	}
}

// The whole path: off, on, the daily limit, and the emergency stop.
func TestSecondCheckRuns(t *testing.T) {
	s, fid := newRetestServer(t)
	s.m.interceptor = intercept.New(s.m.pg)
	task, err := s.m.pg.CreateTaskWithOptions("second check run", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingSecondCheck)
		_, _ = s.m.pg.Exec(`UPDATE findings SET task_id=NULL WHERE id=$1`, fid)
		_ = s.m.pg.DeleteTask(task.ID)
	})
	if _, err := s.m.pg.Exec(`UPDATE findings SET created_at=now()-interval '1 day' WHERE id<>$1`, fid); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`UPDATE findings SET task_id=$2, created_at=now()-interval '10 minutes', verification_status='verified' WHERE id=$1`, fid, task.ID); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	setRetestProvider(s, retestProvider{complete: func(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		if calls.Add(1) == 1 {
			if raw, _ := json.Marshal(req.Messages); !strings.Contains(string(raw), "benign explanation") {
				t.Error("the session did not get the second-check instructions")
			}
			observe(s, intercept.ConvIDFromContext(ctx))
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "r", Name: "record_finding_retest_result",
				Input: json.RawMessage(`{"verdict":"not_reproduced","summary":"the payload is rejected","evidence":"` + observedOutput + `"}`)}}}, "tool_use", llm.Usage{}, nil
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
	}})
	configure := func(enabled bool, limit int) {
		t.Helper()
		raw, _ := json.Marshal(SecondCheckConfig{Enabled: enabled, Severities: []string{"high"}, DailyLimit: limit, Since: time.Now().Add(-time.Hour)})
		if err := s.m.pg.SetSetting(settingSecondCheck, string(raw)); err != nil {
			t.Fatal(err)
		}
	}
	usage, err := s.m.pg.SecondCheckUsage(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	none := func(what string) {
		t.Helper()
		if err := s.secondCheckOnce(t.Context()); err != nil {
			t.Fatal(what, err)
		}
		if rows, _ := s.m.pg.ListFindingRetests(fid); len(rows) != 0 {
			t.Fatalf("%s: a check was started", what)
		}
	}
	none("not configured")
	configure(false, 100)
	none("off")
	if usage.Today > 0 {
		configure(true, usage.Today)
		none("daily limit reached")
	}
	configure(true, usage.Today+1)
	s.setHalted(true)
	none("emergency stop")
	s.setHalted(false)

	if err := s.secondCheckOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	waitRetestIdle(t, s)
	rows, err := s.m.pg.ListFindingRetests(fid)
	if err != nil || len(rows) != 1 || rows[0].Origin != db.RetestSecondCheck || rows[0].Verdict != "not_reproduced" || rows[0].Status != "completed" {
		t.Fatalf("%+v %v", rows, err)
	}
	f, err := s.m.pg.GetFinding(fid)
	if err != nil || f.VerificationStatus != db.VerificationUnverified || f.Status != db.FindingPending || f.CheckVerdict != "not_reproduced" {
		t.Fatalf("%+v %v", f, err)
	}
	if err := s.secondCheckOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if rows, _ := s.m.pg.ListFindingRetests(fid); len(rows) != 1 {
		t.Fatalf("checked %d times", len(rows))
	}
}

// A finding nothing recorded supports is confirmed only when the operator insists.
func TestConfirmUnprovenFindingNeedsInsistence(t *testing.T) {
	s, fid := newRetestServer(t)
	status := func() string {
		f, err := s.m.pg.GetFinding(fid)
		if err != nil {
			t.Fatal(err)
		}
		return f.Status
	}
	w := retestRequest(s.patchFinding, "PATCH", fid, `{"status":"confirmed","severity":"low"}`)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"code":"unproven"`) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if f, _ := s.m.pg.GetFinding(fid); f.Status != db.FindingPending || f.Severity != "high" {
		t.Fatalf("a refused request changed the finding: %+v", f)
	}
	w = retestRequest(s.bulkPatchFindingStatus, "POST", 0, fmt.Sprintf(`{"ids":[%d],"status":"confirmed"}`, fid))
	if w.Code != http.StatusConflict || status() != db.FindingPending {
		t.Fatalf("bulk: %d %s", w.Code, w.Body)
	}
	// Other states are the operator's to set.
	if w = retestRequest(s.patchFinding, "PATCH", fid, `{"status":"in_progress"}`); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if w = retestRequest(s.patchFinding, "PATCH", fid, `{"status":"confirmed","accept_unproven":true}`); w.Code != 200 || status() != db.FindingConfirmed {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if !strings.Contains(w.Body.String(), `"proof":"none"`) {
		t.Fatalf("insisting turned into proof: %s", w.Body)
	}
	// With recorded evidence nothing has to be insisted on.
	if _, err := s.m.pg.Exec(`UPDATE findings SET status='pending', evidence_origin=$2, similar_to=1 WHERE id=$1`, fid, db.EvidenceOriginRecorded); err != nil {
		t.Fatal(err)
	}
	if w = retestRequest(s.patchFinding, "PATCH", fid, `{"status":"confirmed"}`); w.Code != 200 || !strings.Contains(w.Body.String(), `"proof":"output"`) || !strings.Contains(w.Body.String(), `"similar_to":"1"`) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if w = retestRequest(s.patchFinding, "PATCH", fid, `{"similar_dismissed":true}`); w.Code != 200 || strings.Contains(w.Body.String(), "similar_to") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}
