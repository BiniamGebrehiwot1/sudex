package server

import (
	"strings"
	"testing"
)

// TestCollectorPostureIngest drives an enrolled agent reporting its host's open
// ports and checks the ingest contract: non-loopback services are folded into the
// asset graph, loopback/empty/invalid entries are skipped, a bad bearer is
// rejected, and a repeat report is idempotent.
func TestCollectorPostureIngest(t *testing.T) {
	_, m, operator, do := agentServer(t)

	task, err := m.CreateTask("host agent posture", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}

	// Mint a token and enroll an agent.
	w := do("POST", "/api/tasks/"+task.ID+"/host-agents/token", operator, `{}`)
	var mint struct {
		Token string `json:"token"`
	}
	decodeBody(t, w, &mint)
	w = do("POST", "/api/host-agents/enroll", "", `{"token":"`+mint.Token+`","name":"srv01","host_info":{"hostname":"srv01","os":"windows","ips":["192.168.50.10"]}}`)
	var enr struct {
		AgentToken string `json:"agent_token"`
	}
	decodeBody(t, w, &enr)
	if enr.AgentToken == "" {
		t.Fatal("no agent bearer")
	}

	// Report posture: 2 real services (445 generic, 8080 http) + 3 that must be
	// skipped (loopback, empty ip, port 0).
	body := `{"os":"windows","listening":[
		{"ip":"192.168.50.10","port":445,"service":"microsoft-ds"},
		{"ip":"192.168.50.10","port":8080},
		{"ip":"127.0.0.1","port":3000},
		{"ip":"","port":22},
		{"ip":"192.168.50.10","port":0}
	]}`
	w = do("POST", "/api/host-agents/posture", enr.AgentToken, body)
	if w.Code != 200 {
		t.Fatalf("posture: got %d: %s", w.Code, w.Body.String())
	}
	var rep struct {
		Ingested int `json:"ingested"`
		Skipped  int `json:"skipped"`
	}
	decodeBody(t, w, &rep)
	if rep.Ingested != 2 || rep.Skipped != 3 {
		t.Fatalf("posture counts: ingested=%d skipped=%d, want 2/3", rep.Ingested, rep.Skipped)
	}

	// A bad bearer is rejected.
	if w = do("POST", "/api/host-agents/posture", "sdxa_bogus", body); w.Code != 401 {
		t.Fatalf("posture with bad bearer: expected 401, got %d", w.Code)
	}

	// Reporting again is idempotent (upserts, no error).
	if w = do("POST", "/api/host-agents/posture", enr.AgentToken, body); w.Code != 200 {
		t.Fatalf("second posture: got %d: %s", w.Code, w.Body.String())
	}

	// The non-loopback services landed as assets for the task.
	w = do("GET", "/api/assets?type=service", operator, "")
	if w.Code != 200 {
		t.Fatalf("list services: got %d: %s", w.Code, w.Body.String())
	}
	if b := w.Body.String(); !strings.Contains(b, "192.168.50.10") {
		t.Fatalf("service assets missing the reported host: %s", b)
	}
}

// TestParsePortsEquivalentOnServerAndAgent is a light guard that the well-known
// HTTP-port detection used by the ingest path classifies common ports correctly.
func TestHTTPSchemeDetection(t *testing.T) {
	cases := []struct {
		port    int
		service string
		scheme  string
		isHTTP  bool
	}{
		{80, "", "http", true},
		{443, "", "https", true},
		{8080, "", "http", true},
		{8443, "", "https", true},
		{445, "", "", false},
		{22, "ssh", "", false},
		{1234, "http", "http", true},
		{1234, "https", "https", true},
	}
	for _, c := range cases {
		scheme, ok := httpScheme(c.port, c.service)
		if ok != c.isHTTP || scheme != c.scheme {
			t.Errorf("httpScheme(%d,%q) = (%q,%v), want (%q,%v)", c.port, c.service, scheme, ok, c.scheme, c.isHTTP)
		}
	}
}
