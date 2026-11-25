package server

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"sort"
	"strings"

	"sudex/db"
)

// Host collector agents — scope-gated network sweep (PR3).
//
// PR2 reported facts about the host the agent runs on, which need no cross-host
// scope gate. This is the first capability that reaches OTHER hosts, so it is
// gated on both ends by the task's authorised scope — its allow rules, the same
// whitelist db.EvaluateAssetGate enforces for every asset the platform records:
//
//   - GET /api/host-agents/targets hands the agent ONLY the hosts the task's
//     allow rules cover. The agent never chooses what to scan; it is given an
//     explicit, capped list expanded from the allow-rule ip/cidr patterns, with
//     the agent's own addresses and loopback left out. With no ip/cidr allow
//     scope the list is empty: the collector does not sweep an undeclared network.
//   - POST /api/host-agents/sweep re-checks every reported host against the gate
//     before recording anything, so a buggy or tampered agent still cannot write a
//     host outside scope. In-scope open services are folded into the asset graph by
//     the same path as posture; out-of-scope ones are counted and dropped.

// maxSweepTargets caps how many concrete hosts one targets response expands to. An
// allow range larger than this is reported as skipped rather than expanded, so an
// over-broad scope narrows the sweep instead of ballooning it. 4096 = one /20.
const maxSweepTargets = 4096

// collectorTargets: GET /api/host-agents/targets
// Auth: Authorization: Bearer <agent_token>. Returns the in-scope hosts the agent
// should sweep, derived from the task's allow rules.
func (s *Server) collectorTargets(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	agent, err := pg.HostAgentByToken(extractToken(r))
	if err != nil {
		writeErr(w, 401, "agent token is invalid or revoked")
		return
	}
	as := s.assetStore()
	if as == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	_, allow, err := as.TaskInterceptRulesSplit(agent.TaskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	targets, truncated, skipped := expandAllowTargets(allow, agentOwnIPs(agent.HostInfo), maxSweepTargets)
	writeJSON(w, 200, map[string]any{
		"targets":       targets,
		"total":         len(targets),
		"truncated":     truncated,
		"skipped_large": skipped,
	})
}

// collectorSweep: POST /api/host-agents/sweep
// Auth: Authorization: Bearer <agent_token>. Ingests open services found on OTHER
// hosts, re-checking each host against the task's scope gate before recording it.
func (s *Server) collectorSweep(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	agent, err := pg.HostAgentByToken(extractToken(r))
	if err != nil {
		writeErr(w, 401, "agent token is invalid or revoked")
		return
	}
	var req postureReq
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	as := s.assetStore()
	if as == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	// The same gate the rest of the platform records assets through: global block
	// rules ∪ the task's block rules, then the task's allow (whitelist) rules.
	taskBlock, allow, err := as.TaskInterceptRulesSplit(agent.TaskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	globalBlock, err := as.ListAssetInterceptRules()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	block := append(globalBlock, taskBlock...)

	ingested, skipped, rejected := 0, 0, 0
	for _, l := range req.Listening {
		ip := strings.TrimSpace(l.IP)
		if ip == "" || l.Port <= 0 || l.Port > 65535 || isLoopbackIP(ip) {
			skipped++
			continue
		}
		// Defence in depth: never trust the agent's target list — re-check every
		// reported host against the task's scope before it becomes an asset.
		if !db.EvaluateAssetGate(block, allow, nil, []string{ip}, nil).Allowed {
			rejected++
			continue
		}
		if upsertPostureService(as, agent.TaskID, ip, l.Port, l.Service) {
			ingested++
		} else {
			skipped++
		}
	}
	_ = pg.TouchHostAgent(agent.ID, nil) // refresh last_seen; host facts unchanged
	writeJSON(w, 200, map[string]any{"ok": true, "ingested": ingested, "skipped": skipped, "rejected": rejected})
}

// agentOwnIPs parses an agent's stored host_info into the set of its own
// addresses, so the sweep never hands the agent back its own host.
func agentOwnIPs(raw []byte) map[string]bool {
	out := map[string]bool{}
	if len(raw) == 0 {
		return out
	}
	var hi agentHostInfo
	if err := json.Unmarshal(raw, &hi); err != nil {
		return out
	}
	for _, ip := range hi.IPs {
		if a, err := netip.ParseAddr(strings.TrimSpace(ip)); err == nil {
			out[a.Unmap().String()] = true
		}
	}
	return out
}

// expandAllowTargets turns a task's ip/cidr allow rules into the concrete host
// addresses a collector should probe. exclude holds addresses to leave out (the
// agent's own host). Only exact_ip and cidr allow rules contribute; loopback and
// unspecified addresses are dropped, and a range with more addresses than the
// budget is reported in skippedLarge rather than expanded. targets is sorted and
// de-duplicated; truncated is set when the budget was hit.
func expandAllowTargets(allow []db.AssetInterceptRule, exclude map[string]bool, limit int) (targets []string, truncated bool, skippedLarge []string) {
	seen := map[string]bool{}
	add := func(a netip.Addr) bool { // false → budget exhausted, stop
		if len(seen) >= limit {
			truncated = true
			return false
		}
		if a.IsLoopback() || a.IsUnspecified() {
			return true
		}
		s := a.Unmap().String()
		if exclude[s] || seen[s] {
			return true
		}
		seen[s] = true
		targets = append(targets, s)
		return true
	}
	for _, r := range allow {
		if !r.Enabled {
			continue
		}
		pat := strings.TrimSpace(r.Pattern)
		switch r.Kind {
		case "exact_ip":
			if a, err := netip.ParseAddr(pat); err == nil {
				add(a)
			}
		case "cidr":
			p, err := netip.ParsePrefix(pat)
			if err != nil {
				continue
			}
			p = p.Masked()
			hostBits := p.Addr().BitLen() - p.Bits()
			// Skip a range larger than the whole budget: an over-broad scope should
			// narrow the sweep, not fill it from one range. The >=63 guard also keeps
			// the shift below in range for an IPv6 prefix.
			if hostBits < 0 || hostBits >= 63 || uint64(1)<<uint(hostBits) > uint64(limit) {
				skippedLarge = append(skippedLarge, pat)
				continue
			}
			for a := p.Addr(); p.Contains(a); a = a.Next() {
				if !add(a) {
					break
				}
			}
		}
	}
	sort.Slice(targets, func(i, j int) bool {
		ai, _ := netip.ParseAddr(targets[i])
		aj, _ := netip.ParseAddr(targets[j])
		return ai.Less(aj)
	})
	return targets, truncated, skippedLarge
}
