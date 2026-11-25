package server

import (
	"reflect"
	"strings"
	"testing"

	"sudex/db"
)

// TestExpandAllowTargets is the pure target-expansion logic — no database needed.
func TestExpandAllowTargets(t *testing.T) {
	rules := []db.AssetInterceptRule{
		{Enabled: true, Kind: "cidr", Pattern: "10.0.0.0/30"},            // .0 .1 .2 .3
		{Enabled: true, Kind: "exact_ip", Pattern: "192.168.1.50"},       // single host
		{Enabled: false, Kind: "exact_ip", Pattern: "172.16.0.9"},        // disabled → ignored
		{Enabled: true, Kind: "cidr", Pattern: "10.0.0.0/8"},             // too large → skipped
		{Enabled: true, Kind: "exact_domain", Pattern: "ad.example.com"}, // not ip/cidr → ignored
	}
	exclude := map[string]bool{"10.0.0.2": true} // the agent's own host
	targets, truncated, skipped := expandAllowTargets(rules, exclude, maxSweepTargets)

	want := []string{"10.0.0.0", "10.0.0.1", "10.0.0.3", "192.168.1.50"}
	if !reflect.DeepEqual(targets, want) {
		t.Fatalf("targets = %v, want %v", targets, want)
	}
	if truncated {
		t.Errorf("did not expect truncation")
	}
	if len(skipped) != 1 || skipped[0] != "10.0.0.0/8" {
		t.Errorf("expected the /8 range skipped as large, got %v", skipped)
	}

	// The budget caps the output across ranges and flags truncation: a /30 fills
	// the budget of 4, so the extra host trips the cap.
	more := []db.AssetInterceptRule{
		{Enabled: true, Kind: "cidr", Pattern: "10.1.0.0/30"},
		{Enabled: true, Kind: "exact_ip", Pattern: "192.168.9.9"},
	}
	capped, trunc, _ := expandAllowTargets(more, nil, 4)
	if len(capped) != 4 || !trunc {
		t.Fatalf("expected 4 targets and truncated=true, got %d trunc=%v (%v)", len(capped), trunc, capped)
	}
}

// TestCollectorTargetsFromAllowScope checks the server hands an agent only the
// hosts the task's allow scope covers, with the agent's own host left out, and
// nothing when the task declares no ip/cidr scope.
func TestCollectorTargetsFromAllowScope(t *testing.T) {
	_, m, operator, do := agentServer(t)
	pg := m.PG()

	task, err := m.CreateTask("sweep targets", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid := parseInt64(t, task.ID)
	if _, err := pg.Assets().CreateTaskInterceptRule(tid, "allow", "cidr", "10.0.0.0/29", "", true); err != nil {
		t.Fatal(err)
	}

	// Enroll an agent whose own host is 10.0.0.1 — it must not be handed to itself.
	w := do("POST", "/api/tasks/"+task.ID+"/host-agents/token", operator, `{}`)
	var mint struct {
		Token string `json:"token"`
	}
	decodeBody(t, w, &mint)
	w = do("POST", "/api/host-agents/enroll", "",
		`{"token":"`+mint.Token+`","name":"dc","host_info":{"hostname":"dc","os":"windows","ips":["10.0.0.1"]}}`)
	var enr struct {
		AgentToken string `json:"agent_token"`
	}
	decodeBody(t, w, &enr)

	w = do("GET", "/api/host-agents/targets", enr.AgentToken, "")
	if w.Code != 200 {
		t.Fatalf("targets: got %d: %s", w.Code, w.Body.String())
	}
	var tr struct {
		Targets []string `json:"targets"`
		Total   int      `json:"total"`
	}
	decodeBody(t, w, &tr)
	has := func(ip string) bool {
		for _, x := range tr.Targets {
			if x == ip {
				return true
			}
		}
		return false
	}
	if !has("10.0.0.2") || !has("10.0.0.6") {
		t.Fatalf("expected in-scope hosts in targets, got %v", tr.Targets)
	}
	if has("10.0.0.1") {
		t.Fatalf("the agent's own host 10.0.0.1 must be excluded: %v", tr.Targets)
	}
	if tr.Total != 7 { // /29 = 8 addresses minus the agent's own host
		t.Fatalf("expected 7 targets (/29 minus self), got %d: %v", tr.Total, tr.Targets)
	}

	// A bad bearer is rejected.
	if w = do("GET", "/api/host-agents/targets", "sdxa_bogus", ""); w.Code != 401 {
		t.Fatalf("targets with bad bearer: expected 401, got %d", w.Code)
	}

	// A task with no allow scope hands out no targets: the sweep will not touch an
	// undeclared network.
	noscope, err := m.CreateTask("no scope", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	w = do("POST", "/api/tasks/"+noscope.ID+"/host-agents/token", operator, `{}`)
	decodeBody(t, w, &mint)
	w = do("POST", "/api/host-agents/enroll", "",
		`{"token":"`+mint.Token+`","name":"h","host_info":{"ips":["192.168.1.9"]}}`)
	decodeBody(t, w, &enr)
	w = do("GET", "/api/host-agents/targets", enr.AgentToken, "")
	var tr2 struct {
		Total int `json:"total"`
	}
	decodeBody(t, w, &tr2)
	if tr2.Total != 0 {
		t.Fatalf("task with no allow scope should hand out no targets, got %d", tr2.Total)
	}
}

// TestCollectorSweepGate confirms the server re-checks every reported host against
// the task's scope before recording it: an in-scope host is ingested, an
// out-of-scope one is rejected, and loopback is skipped.
func TestCollectorSweepGate(t *testing.T) {
	_, m, operator, do := agentServer(t)
	pg := m.PG()

	task, err := m.CreateTask("sweep gate", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid := parseInt64(t, task.ID)
	if _, err := pg.Assets().CreateTaskInterceptRule(tid, "allow", "cidr", "10.0.0.0/24", "", true); err != nil {
		t.Fatal(err)
	}

	w := do("POST", "/api/tasks/"+task.ID+"/host-agents/token", operator, `{}`)
	var mint struct {
		Token string `json:"token"`
	}
	decodeBody(t, w, &mint)
	w = do("POST", "/api/host-agents/enroll", "",
		`{"token":"`+mint.Token+`","name":"dc","host_info":{"ips":["10.0.0.5"]}}`)
	var enr struct {
		AgentToken string `json:"agent_token"`
	}
	decodeBody(t, w, &enr)

	// 10.0.0.7:445 is in scope → ingested; 8.8.8.8:53 is out of scope → rejected;
	// 127.0.0.1:3000 is loopback → skipped.
	body := `{"listening":[
		{"ip":"10.0.0.7","port":445,"service":"microsoft-ds"},
		{"ip":"8.8.8.8","port":53},
		{"ip":"127.0.0.1","port":3000}
	]}`
	w = do("POST", "/api/host-agents/sweep", enr.AgentToken, body)
	if w.Code != 200 {
		t.Fatalf("sweep: got %d: %s", w.Code, w.Body.String())
	}
	var rep struct {
		Ingested int `json:"ingested"`
		Skipped  int `json:"skipped"`
		Rejected int `json:"rejected"`
	}
	decodeBody(t, w, &rep)
	if rep.Ingested != 1 || rep.Rejected != 1 || rep.Skipped != 1 {
		t.Fatalf("sweep counts: %+v, want ingested=1 rejected=1 skipped=1", rep)
	}

	// A bad bearer is rejected.
	if w = do("POST", "/api/host-agents/sweep", "sdxa_bogus", body); w.Code != 401 {
		t.Fatalf("sweep with bad bearer: expected 401, got %d", w.Code)
	}

	// The in-scope host landed as a service asset; the out-of-scope one did not.
	w = do("GET", "/api/assets?type=service", operator, "")
	if w.Code != 200 {
		t.Fatalf("list services: got %d: %s", w.Code, w.Body.String())
	}
	b := w.Body.String()
	if !strings.Contains(b, "10.0.0.7") {
		t.Fatalf("in-scope service missing from the asset graph: %s", b)
	}
	if strings.Contains(b, "8.8.8.8") {
		t.Fatalf("out-of-scope host must never be recorded: %s", b)
	}
}
