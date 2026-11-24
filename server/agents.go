package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"sudex/db"
)

// Host collector agents — HTTP layer (PR1: enrollment + skeleton).
//
// Two audiences share this file:
//
//   - Operator routes (behind the normal JWT session) mint and manage per-task
//     enrollment tokens and list/revoke enrolled agents. They live under
//     /api/tasks/{id}/host-agents and /api/host-agents.
//   - Agent routes (POST /api/host-agents/enroll and /api/host-agents/heartbeat) are exempt
//     from the operator session in requireAuth and authenticate themselves: enroll
//     by the enrollment token in the body, heartbeat by the agent bearer. They are
//     the only two agent-facing endpoints, so the exemption is by exact path.
//
// The write path a collector will grow into is already here in miniature: on
// enroll and on every heartbeat the agent's own host facts are folded into the
// task's asset graph, tagged to that task, so the end-to-end round trip is
// exercised before any target enumeration exists.

// agentHostInfo is the host self-description an agent reports. It is stored
// verbatim as host_agents.host_info and also parsed to register the host.
type agentHostInfo struct {
	Hostname string   `json:"hostname"`
	OS       string   `json:"os"`
	IPs      []string `json:"ips"`
}

// ---- operator routes --------------------------------------------------------

// agentTaskID resolves {id} to a numeric task id, writing the error response on
// failure (mirrors taskCredentialTaskID).
func (s *Server) agentTaskID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return 0, false
	}
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 500, "task id is not numeric")
		return 0, false
	}
	return id, true
}

// mintEnrollToken: POST /api/tasks/{id}/agents/token
// Body: {"label": "...", "ttl_hours": 24}. Returns the plaintext token once.
func (s *Server) mintEnrollToken(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := s.agentTaskID(w, r)
	if !ok {
		return
	}
	var req struct {
		Label    string `json:"label"`
		TTLHours int    `json:"ttl_hours"`
	}
	_ = decode(w, r, &req) // empty body is fine: no label, no expiry
	var ttl time.Duration
	if req.TTLHours > 0 {
		ttl = time.Duration(req.TTLHours) * time.Hour
	}
	token, tok, err := pg.CreateEnrollToken(taskID, req.Label, ttl)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{
		"token":      token, // shown once; only its hash is stored
		"id":         tok.ID,
		"task_id":    tok.TaskID,
		"label":      tok.Label,
		"expires_at": tok.ExpiresAt,
	})
}

// listTaskAgents: GET /api/tasks/{id}/agents — agents and enrollment tokens for a task.
func (s *Server) listTaskAgents(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := s.agentTaskID(w, r)
	if !ok {
		return
	}
	agents, err := pg.ListHostAgents(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	tokens, err := pg.ListEnrollTokens(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"agents": hostAgentDTOs(agents),
		"tokens": tokens,
	})
}

// listAgents: GET /api/host-agents — every enrolled agent (Agents page).
func (s *Server) listAgents(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	agents, err := pg.ListHostAgents(0)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, hostAgentDTOs(agents))
}

// revokeAgent: POST /api/host-agents/{id}/revoke — disables an agent's bearer.
func (s *Server) revokeAgent(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid agent id")
		return
	}
	if err := pg.RevokeHostAgent(id); err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// revokeEnrollToken: POST /api/tasks/{id}/agents/token/{tid}/revoke
func (s *Server) revokeEnrollToken(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := s.agentTaskID(w, r)
	if !ok {
		return
	}
	tid, err := strconv.ParseInt(r.PathValue("tid"), 10, 64)
	if err != nil || tid <= 0 {
		writeErr(w, 400, "invalid token id")
		return
	}
	if err := pg.RevokeEnrollToken(taskID, tid); err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// hostAgentDTOs is the list shape the UI consumes. The token hash is never included.
func hostAgentDTOs(agents []db.HostAgent) []map[string]any {
	out := make([]map[string]any, 0, len(agents))
	for _, a := range agents {
		out = append(out, map[string]any{
			"id": a.ID, "task_id": a.TaskID, "name": a.Name, "status": a.Status,
			"host_info": a.HostInfo, "last_seen": a.LastSeen, "created_at": a.CreatedAt,
		})
	}
	return out
}

// ---- agent routes (exempt from the operator session) ------------------------

// enrollAgent: POST /api/host-agents/enroll
// Body: {"token": "sdxe_...", "name": "...", "host_info": {...}}.
// Trades a valid enrollment token for an agent bearer scoped to the token's task.
func (s *Server) enrollAgent(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Token    string          `json:"token"`
		Name     string          `json:"name"`
		HostInfo json.RawMessage `json:"host_info"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if req.Token == "" {
		writeErr(w, 400, "token is required")
		return
	}
	agent, bearer, err := pg.EnrollHostAgent(req.Token, req.Name, req.HostInfo)
	if err != nil {
		// Unknown / revoked / expired are indistinguishable by design.
		writeErr(w, 401, err.Error())
		return
	}
	registered := s.registerAgentHost(agent.TaskID, req.HostInfo)
	scope, _ := s.agentScope(agent.TaskID)
	writeJSON(w, 201, map[string]any{
		"agent_id":    agent.ID,
		"agent_token": bearer, // shown once; only its hash is stored
		"task_id":     agent.TaskID,
		"name":        agent.Name,
		"registered":  registered, // host IPs folded into the asset graph
		"scope":       scope,
	})
}

// agentHeartbeat: POST /api/host-agents/heartbeat
// Auth: Authorization: Bearer <agent_token>. Body: {"host_info": {...}} (optional).
// Refreshes last_seen, updates host facts, and re-registers the host.
func (s *Server) agentHeartbeat(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	agent, err := pg.HostAgentByToken(extractToken(r))
	if err != nil {
		writeErr(w, 401, "agent token is invalid or revoked")
		return
	}
	var req struct {
		HostInfo json.RawMessage `json:"host_info"`
	}
	_ = decode(w, r, &req) // body is optional
	if err := pg.TouchHostAgent(agent.ID, req.HostInfo); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	registered := s.registerAgentHost(agent.TaskID, req.HostInfo)
	scope, _ := s.agentScope(agent.TaskID)
	writeJSON(w, 200, map[string]any{"ok": true, "registered": registered, "scope": scope})
}

// ---- shared helpers ---------------------------------------------------------

// registerAgentHost folds an agent's reported host facts into the task's asset
// graph: each reported IP becomes an IP asset bound to the hostname and tagged to
// the task. Invalid IPs are skipped. Returns how many IP assets were upserted.
func (s *Server) registerAgentHost(taskID int64, raw json.RawMessage) int {
	if len(raw) == 0 {
		return 0
	}
	var hi agentHostInfo
	if err := json.Unmarshal(raw, &hi); err != nil {
		return 0
	}
	as := s.assetStore()
	if as == nil {
		return 0
	}
	var bound []string
	if hi.Hostname != "" {
		bound = []string{hi.Hostname}
	}
	n := 0
	for _, ip := range hi.IPs {
		if ip == "" {
			continue
		}
		if _, err := as.UpsertIP(db.UpsertIPReq{IP: ip, BoundDomains: bound, TaskID: taskID}); err == nil {
			n++
		}
	}
	return n
}

// agentScope returns the task's authorised scope so an agent knows what it may
// touch. In PR1 the skeleton only registers its own host; the field is populated
// now so the collector capability can honour it without a protocol change.
func (s *Server) agentScope(taskID int64) ([]db.TaskScope, error) {
	as := s.assetStore()
	if as == nil {
		return nil, nil
	}
	return as.ListTaskScopeWithSources(taskID)
}
