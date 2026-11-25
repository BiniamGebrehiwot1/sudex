package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"sudex/db"
)

// Host collector agents — posture reporting (PR2: first collector capability).
//
// A collector reports what TCP services are open on the host it runs on. These
// are facts about the deployment host itself — the box the operator chose to
// install the agent on — so they need no cross-host scope gate; the scope-gated
// network sweep of *other* in-scope targets lives in agent_sweep.go. Each reported service
// is folded into the task's asset graph via the existing AssetStore upsert path,
// tagged to the agent's task, exactly like the ScopeSentry importer.
//
// Loopback-bound services are intentionally not accepted as asset rows: every
// host's 127.0.0.1 would collide on the (domain,ip,port,service) dedup key. The
// agent reports only services reachable on its non-loopback addresses.

// postureReq is the body an agent POSTs to report its host's open services.
type postureReq struct {
	OS        string             `json:"os"`
	Listening []postureListening `json:"listening"`
}

type postureListening struct {
	IP      string `json:"ip"`
	Port    int    `json:"port"`
	Service string `json:"service"`
}

// collectorPosture: POST /api/host-agents/posture
// Auth: Authorization: Bearer <agent_token>. Ingests the host's open services
// into the asset graph and refreshes the agent's last_seen and host facts.
func (s *Server) collectorPosture(w http.ResponseWriter, r *http.Request) {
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

	ingested, skipped := 0, 0
	for _, l := range req.Listening {
		ip := strings.TrimSpace(l.IP)
		// Reject loopback/empty/invalid and bad ports: only non-loopback, reachable
		// services become shared assets (see the file comment on the 127.0.0.1 key).
		if ip == "" || l.Port <= 0 || l.Port > 65535 || isLoopbackIP(ip) {
			skipped++
			continue
		}
		if upsertPostureService(as, agent.TaskID, ip, l.Port, l.Service) {
			ingested++
		} else {
			skipped++
		}
	}

	// Refresh last_seen and fold the OS + a posture summary into host_info without
	// clobbering the hostname/ips recorded at enroll.
	_ = pg.TouchHostAgent(agent.ID, mergeHostInfo(agent.HostInfo, req.OS, ingested))
	writeJSON(w, 200, map[string]any{"ok": true, "ingested": ingested, "skipped": skipped})
}

// upsertPostureService writes one open port as a service asset. HTTP(S) ports
// become HTTP services (so the UI treats them as web endpoints); everything else
// becomes a generic service. Returns false when the upsert was rejected.
func upsertPostureService(as *db.AssetStore, taskID int64, ip string, port int, service string) bool {
	service = strings.ToLower(strings.TrimSpace(service))
	if scheme, ok := httpScheme(port, service); ok {
		url := fmt.Sprintf("%s://%s:%d", scheme, ip, port)
		if _, err := as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: url, IP: ip, TaskID: taskID}); err != nil {
			return false
		}
		return true
	}
	if service == "" {
		service = wellKnownService(port)
	}
	if _, err := as.UpsertOtherService(db.UpsertOtherServiceReq{IP: ip, Port: port, ServiceName: service, TaskID: taskID}); err != nil {
		return false
	}
	return true
}

// httpScheme reports whether a port/service is HTTP(S) and which scheme to use.
func httpScheme(port int, service string) (string, bool) {
	switch service {
	case "http":
		return "http", true
	case "https":
		return "https", true
	}
	switch port {
	case 443, 8443, 9443:
		return "https", true
	case 80, 8080, 8000, 8888:
		return "http", true
	}
	return "", false
}

// isLoopbackIP reports whether an address is an IPv4/IPv6 loopback.
func isLoopbackIP(ip string) bool {
	return ip == "127.0.0.1" || ip == "::1" || strings.HasPrefix(ip, "127.")
}

// mergeHostInfo returns the agent's host_info with os and a posture summary set,
// preserving the hostname/ips recorded at enroll. On any parse trouble it falls
// back to a minimal object so a heartbeat is never lost to a malformed field.
func mergeHostInfo(existing json.RawMessage, os string, openPorts int) json.RawMessage {
	m := map[string]any{}
	if len(existing) > 0 {
		_ = json.Unmarshal(existing, &m)
	}
	if os != "" {
		m["os"] = os
	}
	m["posture"] = map[string]any{"open_ports": openPorts}
	out, err := json.Marshal(m)
	if err != nil {
		return existing
	}
	return out
}

// wellKnownService maps a port to a conventional service label when the agent did
// not supply one. Unknown ports fall back to "tcp/<port>".
func wellKnownService(port int) string {
	if name, ok := wellKnownPorts[port]; ok {
		return name
	}
	return fmt.Sprintf("tcp/%d", port)
}

// wellKnownPorts covers the common Windows/Active-Directory and general service
// ports a collector is most likely to find open on a server.
var wellKnownPorts = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
	88: "kerberos", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn",
	143: "imap", 389: "ldap", 445: "microsoft-ds", 464: "kpasswd", 587: "smtp-submission",
	636: "ldaps", 993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle",
	2049: "nfs", 3268: "globalcat-ldap", 3269: "globalcat-ldaps", 3306: "mysql", 3389: "rdp",
	5432: "postgresql", 5433: "postgresql", 5985: "winrm-http", 5986: "winrm-https",
	6379: "redis", 9389: "adws", 27017: "mongodb",
}
