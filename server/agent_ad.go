package server

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"sudex/db"
)

// Host collector agents — Active Directory discovery (PR4).
//
// An agent that finds a directory port open on a host it was allowed to scan (its
// own host, or a sweep target) sends that host's RootDSE here. The server, not the
// agent, decides what the answer means: a RootDSE that advertises the Active
// Directory capability is a domain controller, and its domain, forest, site, DNS
// host name and functional levels are recorded for the task. A non-AD directory
// (OpenLDAP, AD LDS) is counted and dropped.
//
// The agent can also report DCs that DNS advertises for a discovered domain but
// that it did not query. Those are recorded as advertised, without facts.
//
// Scope is enforced here, on every host, whatever the agent says: the agent's own
// host is accepted (as for posture); any other host must be covered by the task's
// declared allow scope and pass the same gate as the sweep. A task with no allow
// scope records no other host.

// adCapabilityOID is LDAP_CAP_ACTIVE_DIRECTORY_OID: present in supportedCapabilities
// on an AD domain controller (AD LDS advertises a different OID).
const adCapabilityOID = "1.2.840.113556.1.4.800"

// rootDSEKeep lists the RootDSE attributes stored for a DC, keyed by lower-case
// name. Anything else an agent sends is dropped.
var rootDSEKeep = func() map[string]string {
	names := []string{
		"defaultNamingContext", "rootDomainNamingContext", "configurationNamingContext",
		"schemaNamingContext", "namingContexts", "dnsHostName", "serverName",
		"ldapServiceName", "dsServiceName", "domainFunctionality", "forestFunctionality",
		"domainControllerFunctionality", "isGlobalCatalogReady", "isSynchronized",
		"supportedLDAPVersion", "supportedSASLMechanisms", "supportedCapabilities",
		"vendorName", "vendorVersion", "currentTime",
	}
	m := make(map[string]string, len(names))
	for _, n := range names {
		m[strings.ToLower(n)] = n
	}
	return m
}()

// Bounds on what one reported RootDSE may carry.
const (
	maxADReports       = 256
	maxRootDSEValues   = 64
	maxRootDSEValueLen = 1024
)

// adReport is one directory host an agent reports.
type adReport struct {
	IP     string              `json:"ip"`
	Port   int                 `json:"port"`
	Source string              `json:"source"`
	Host   string              `json:"host"`
	Domain string              `json:"domain"`
	Attrs  map[string][]string `json:"attrs"`
}

// collectorAD: POST /api/host-agents/ad
// Auth: Authorization: Bearer <agent_token>. Records the AD domain controllers
// among the reported directory hosts, after the scope check.
func (s *Server) collectorAD(w http.ResponseWriter, r *http.Request) {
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
		Controllers []adReport `json:"controllers"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if len(req.Controllers) > maxADReports {
		writeErr(w, 400, "too many controllers in one report")
		return
	}
	as := s.assetStore()
	if as == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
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
	own := agentOwnIPs(agent.HostInfo)
	inScope := func(ip string) bool {
		if own[ip] {
			return true // the agent's own host, as for posture
		}
		// No declared allow scope means no other host, as for the sweep targets.
		return anyEnabledRule(allow) && db.EvaluateAssetGate(block, allow, nil, []string{ip}, nil).Allowed
	}

	recorded, notAD, rejected, skipped := 0, 0, 0, 0
	agentID := agent.ID
	for _, rep := range req.Controllers {
		a, err := netip.ParseAddr(strings.TrimSpace(rep.IP))
		if err != nil || a.IsLoopback() || a.IsUnspecified() || rep.Port <= 0 || rep.Port > 65535 {
			skipped++
			continue
		}
		ip := a.Unmap().String()
		if !inScope(ip) {
			rejected++
			continue
		}
		var row db.ADController
		switch rep.Source {
		case "rootdse":
			facts, isDC := parseRootDSE(rep.Attrs)
			if !isDC {
				notAD++
				continue
			}
			row = facts
		case "dns-srv":
			row = db.ADController{DNSHostName: cleanDNSName(rep.Host), Domain: cleanDNSName(rep.Domain)}
		default:
			skipped++
			continue
		}
		row.TaskID, row.AgentID, row.IP, row.Port, row.Source = agent.TaskID, &agentID, ip, rep.Port, rep.Source
		if _, err := pg.UpsertADController(row); err != nil {
			skipped++
			continue
		}
		recorded++
		// Bind the DC's DNS name to its address in the asset graph.
		ipReq := db.UpsertIPReq{IP: ip, TaskID: agent.TaskID}
		if row.DNSHostName != "" {
			ipReq.BoundDomains = []string{row.DNSHostName}
		}
		_, _ = as.UpsertIP(ipReq)
	}
	_ = pg.TouchHostAgent(agent.ID, nil)
	writeJSON(w, 200, map[string]any{"ok": true, "recorded": recorded, "not_ad": notAD, "rejected": rejected, "skipped": skipped})
}

// listTaskADControllers: GET /api/tasks/{id}/host-agents/ad — the task's domain
// controllers, with the functional levels named.
func (s *Server) listTaskADControllers(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := s.agentTaskID(w, r)
	if !ok {
		return
	}
	dcs, err := pg.ListADControllers(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]map[string]any, 0, len(dcs))
	for _, c := range dcs {
		out = append(out, map[string]any{
			"id": c.ID, "task_id": c.TaskID, "agent_id": c.AgentID, "ip": c.IP, "port": c.Port,
			"source": c.Source, "advertised": c.Advertised, "dns_host_name": c.DNSHostName,
			"domain": c.Domain, "forest": c.Forest, "site": c.Site,
			"domain_level": c.DomainLevel, "domain_level_name": adLevelName(c.DomainLevel),
			"forest_level": c.ForestLevel, "forest_level_name": adLevelName(c.ForestLevel),
			"dc_level": c.DCLevel, "dc_level_name": adLevelName(c.DCLevel),
			"global_catalog": c.GlobalCatalog, "root_dse": c.RootDSE,
			"first_seen": c.FirstSeen, "last_seen": c.LastSeen,
		})
	}
	writeJSON(w, 200, map[string]any{"controllers": out})
}

// parseRootDSE reads the facts of a RootDSE and reports whether it is an AD domain
// controller. Attribute names are matched case-insensitively; only the attributes
// in rootDSEKeep are kept, bounded in count and size.
func parseRootDSE(raw map[string][]string) (db.ADController, bool) {
	attrs := map[string][]string{}
	for name, vals := range raw {
		canon, ok := rootDSEKeep[strings.ToLower(name)]
		if !ok {
			continue
		}
		if len(vals) > maxRootDSEValues {
			vals = vals[:maxRootDSEValues]
		}
		kept := make([]string, 0, len(vals))
		for _, v := range vals {
			if len(v) > maxRootDSEValueLen {
				v = v[:maxRootDSEValueLen]
			}
			kept = append(kept, v)
		}
		attrs[canon] = kept
	}
	get := func(name string) string {
		if v := attrs[name]; len(v) > 0 {
			return strings.TrimSpace(v[0])
		}
		return ""
	}
	isDC := false
	for _, oid := range attrs["supportedCapabilities"] {
		if strings.TrimSpace(oid) == adCapabilityOID {
			isDC = true
		}
	}
	if !isDC {
		return db.ADController{}, false
	}
	c := db.ADController{
		DNSHostName: cleanDNSName(get("dnsHostName")),
		Domain:      dnToDomain(get("defaultNamingContext")),
		Forest:      dnToDomain(get("rootDomainNamingContext")),
		Site:        siteFromServerName(get("serverName")),
		DomainLevel: adLevel(get("domainFunctionality")),
		ForestLevel: adLevel(get("forestFunctionality")),
		DCLevel:     adLevel(get("domainControllerFunctionality")),
	}
	if gc := get("isGlobalCatalogReady"); gc != "" {
		b := strings.EqualFold(gc, "TRUE")
		c.GlobalCatalog = &b
	}
	c.RootDSE, _ = json.Marshal(attrs)
	return c, true
}

// dnToDomain turns "DC=corp,DC=example,DC=com" into "corp.example.com".
func dnToDomain(dn string) string {
	var labels []string
	for _, rdn := range strings.Split(dn, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(rdn), "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "DC") && strings.TrimSpace(v) != "" {
			labels = append(labels, strings.TrimSpace(v))
		}
	}
	return cleanDNSName(strings.Join(labels, "."))
}

// siteFromServerName returns the AD site from a serverName DN such as
// "CN=DC01,CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,...":
// the RDN right after CN=Servers.
func siteFromServerName(dn string) string {
	parts := strings.Split(dn, ",")
	for i := 0; i+1 < len(parts); i++ {
		if strings.EqualFold(strings.TrimSpace(parts[i]), "CN=Servers") {
			if k, v, ok := strings.Cut(strings.TrimSpace(parts[i+1]), "="); ok && strings.EqualFold(k, "CN") {
				return strings.TrimSpace(v)
			}
		}
	}
	return ""
}

// cleanDNSName lower-cases a DNS name, drops a trailing dot and returns "" for
// anything that is not a plausible host or domain name.
func cleanDNSName(s string) string {
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if s == "" || len(s) > 253 {
		return ""
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_') {
			return ""
		}
	}
	return s
}

// adLevel parses a functional-level attribute; anything outside 0..20 is unknown.
func adLevel(s string) *int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 0 || n > 20 {
		return nil
	}
	return &n
}

// adLevelName names a domain, forest or DC functional level.
func adLevelName(level *int) string {
	if level == nil {
		return ""
	}
	switch *level {
	case 0:
		return "Windows 2000"
	case 1:
		return "Windows Server 2003 interim"
	case 2:
		return "Windows Server 2003"
	case 3:
		return "Windows Server 2008"
	case 4:
		return "Windows Server 2008 R2"
	case 5:
		return "Windows Server 2012"
	case 6:
		return "Windows Server 2012 R2"
	case 7:
		return "Windows Server 2016"
	case 10:
		return "Windows Server 2025"
	}
	return "level " + strconv.Itoa(*level)
}

// anyEnabledRule reports whether a rule list has an enabled rule.
func anyEnabledRule(rules []db.AssetInterceptRule) bool {
	for _, r := range rules {
		if r.Enabled {
			return true
		}
	}
	return false
}
