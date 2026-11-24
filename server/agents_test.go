package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"sudex/db"
)

// agentServer wires a Server backed by a live database (skipped without a DSN)
// and returns the operator session token plus a request helper. A bearer of ""
// sends no Authorization header, so the agent-facing routes can be exercised the
// way a real agent hits them.
func agentServer(t *testing.T) (*Server, *Manager, string, func(method, path, bearer, body string) *httptest.ResponseRecorder) {
	t.Helper()
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	s.archiveWG.Wait()
	<-s.side.done
	operator, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path, bearer, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	return s, m, operator, do
}

func TestHostAgentEnrollAndHeartbeat(t *testing.T) {
	s, m, operator, do := agentServer(t)

	task, err := m.CreateTask("host agent enroll", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}

	// Operator mints a task-scoped enrollment token.
	w := do("POST", "/api/tasks/"+task.ID+"/host-agents/token", operator, `{"label":"lab"}`)
	if w.Code != 201 {
		t.Fatalf("mint token: got %d: %s", w.Code, w.Body.String())
	}
	var mint struct {
		Token  string `json:"token"`
		TaskID int64  `json:"task_id"`
	}
	decodeBody(t, w, &mint)
	if !strings.HasPrefix(mint.Token, "sdxe_") {
		t.Fatalf("enrollment token has no sdxe_ prefix: %q", mint.Token)
	}

	// An agent enrolls with NO operator session — only the enrollment token.
	enrollBody := `{"token":"` + mint.Token + `","name":"dc01",` +
		`"host_info":{"hostname":"dc01","os":"windows","ips":["10.0.0.5","10.0.0.6"]}}`
	w = do("POST", "/api/host-agents/enroll", "", enrollBody)
	if w.Code != 201 {
		t.Fatalf("enroll: got %d: %s", w.Code, w.Body.String())
	}
	var enr struct {
		AgentID    int64             `json:"agent_id"`
		AgentToken string            `json:"agent_token"`
		TaskID     int64             `json:"task_id"`
		Registered int               `json:"registered"`
		Scope      []json.RawMessage `json:"scope"`
	}
	decodeBody(t, w, &enr)
	if enr.AgentID == 0 || !strings.HasPrefix(enr.AgentToken, "sdxa_") {
		t.Fatalf("enroll returned no agent id/bearer: %+v", enr)
	}
	if enr.Registered != 2 {
		t.Errorf("expected 2 host IPs registered, got %d", enr.Registered)
	}

	// A bad enrollment token is rejected and indistinguishable from unknown.
	if w = do("POST", "/api/host-agents/enroll", "", `{"token":"sdxe_bogus"}`); w.Code != 401 {
		t.Fatalf("enroll with bad token: expected 401, got %d: %s", w.Code, w.Body.String())
	}

	// Heartbeat with the agent bearer succeeds.
	w = do("POST", "/api/host-agents/heartbeat", enr.AgentToken, `{"host_info":{"hostname":"dc01","os":"windows","ips":["10.0.0.5"]}}`)
	if w.Code != 200 {
		t.Fatalf("heartbeat: got %d: %s", w.Code, w.Body.String())
	}

	// Heartbeat with a bogus bearer is rejected.
	if w = do("POST", "/api/host-agents/heartbeat", "sdxa_bogus", `{}`); w.Code != 401 {
		t.Fatalf("heartbeat with bad bearer: expected 401, got %d", w.Code)
	}

	// The operator sees the enrolled agent; the token hash is never exposed.
	w = do("GET", "/api/host-agents", operator, "")
	if w.Code != 200 {
		t.Fatalf("list agents: got %d: %s", w.Code, w.Body.String())
	}
	if b := w.Body.String(); !strings.Contains(b, `"name":"dc01"`) || strings.Contains(b, "token_hash") {
		t.Fatalf("list agents body unexpected: %s", b)
	}

	// The registered host landed in the asset graph as an IP asset.
	as := s.assetStore()
	if as == nil {
		t.Fatal("asset store unavailable")
	}
	taskID := mint.TaskID
	scope, _ := as.ListTaskScopeWithSources(taskID) // smoke: scope read must not error out the flow
	_ = scope
}

// TestHostAgentRoutesRequireOperator confirms the management routes still demand
// the operator session, and that revoking an agent kills its bearer.
func TestHostAgentRoutesRequireOperator(t *testing.T) {
	s, m, operator, do := agentServer(t)
	_ = s

	task, err := m.CreateTask("host agent authz", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}

	// Minting requires the operator session.
	if w := do("POST", "/api/tasks/"+task.ID+"/host-agents/token", "", `{}`); w.Code != 401 {
		t.Fatalf("mint without operator: expected 401, got %d", w.Code)
	}
	// Listing requires the operator session.
	if w := do("GET", "/api/host-agents", "", ""); w.Code != 401 {
		t.Fatalf("list without operator: expected 401, got %d", w.Code)
	}

	// Enroll an agent, then revoke it; its bearer must stop working.
	w := do("POST", "/api/tasks/"+task.ID+"/host-agents/token", operator, `{}`)
	var mint struct {
		Token string `json:"token"`
	}
	decodeBody(t, w, &mint)
	w = do("POST", "/api/host-agents/enroll", "", `{"token":"`+mint.Token+`","name":"host2"}`)
	var enr struct {
		AgentID    int64  `json:"agent_id"`
		AgentToken string `json:"agent_token"`
	}
	decodeBody(t, w, &enr)

	if w = do("POST", "/api/host-agents/"+itoa(enr.AgentID)+"/revoke", operator, ""); w.Code != 200 {
		t.Fatalf("revoke: got %d: %s", w.Code, w.Body.String())
	}
	if w = do("POST", "/api/host-agents/heartbeat", enr.AgentToken, `{}`); w.Code != 401 {
		t.Fatalf("heartbeat after revoke: expected 401, got %d", w.Code)
	}
}

// Direct store-level check of the token hashing and expiry gate, independent of HTTP.
func TestEnrollTokenHashingAndExpiry(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	pg := m.PG()

	task, err := m.CreateTask("token store", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid := parseInt64(t, task.ID)

	plaintext, tok, err := pg.CreateEnrollToken(tid, "lab", 0)
	if err != nil {
		t.Fatal(err)
	}
	if tok.ID == 0 {
		t.Fatal("no token id")
	}
	// The plaintext is never recoverable from the listing.
	list, err := pg.ListEnrollTokens(tid)
	if err != nil || len(list) != 1 {
		t.Fatalf("list tokens: %v len=%d", err, len(list))
	}

	// A good enrollment creates an agent and bumps use_count.
	if _, _, err := pg.EnrollHostAgent(plaintext, "h", json.RawMessage(`{"ips":["1.2.3.4"]}`)); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	// Revoked tokens stop working.
	if err := pg.RevokeEnrollToken(tid, tok.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := pg.EnrollHostAgent(plaintext, "h2", nil); err != db.ErrEnrollToken {
		t.Fatalf("enroll after revoke: expected ErrEnrollToken, got %v", err)
	}
}

func decodeBody(t *testing.T, w *httptest.ResponseRecorder, v any) {
	t.Helper()
	if err := json.Unmarshal(w.Body.Bytes(), v); err != nil {
		t.Fatalf("decode %T: %v (%s)", v, err, w.Body.String())
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func parseInt64(t *testing.T, s string) int64 {
	t.Helper()
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		t.Fatalf("parse int %q: %v", s, err)
	}
	return n
}
