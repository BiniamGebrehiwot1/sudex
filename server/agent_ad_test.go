package server

import (
	"encoding/json"
	"strings"
	"testing"
)

// dcRootDSE is a trimmed RootDSE as a Windows Server 2016 domain controller
// returns it, with attribute names in mixed case as some servers send them.
func dcRootDSE() map[string][]string {
	return map[string][]string{
		"defaultNamingContext":          {"DC=corp,DC=example,DC=com"},
		"rootDomainNamingContext":       {"DC=example,DC=com"},
		"dnshostname":                   {"DC01.corp.example.com"},
		"serverName":                    {"CN=DC01,CN=Servers,CN=HQ-Site,CN=Sites,CN=Configuration,DC=example,DC=com"},
		"domainFunctionality":           {"7"},
		"forestFunctionality":           {"6"},
		"domainControllerFunctionality": {"10"},
		"isGlobalCatalogReady":          {"TRUE"},
		"supportedCapabilities":         {"1.2.840.113556.1.4.800", "1.2.840.113556.1.4.1670"},
		"someOtherAttribute":            {"dropped"},
	}
}

func TestParseRootDSE(t *testing.T) {
	c, isDC := parseRootDSE(dcRootDSE())
	if !isDC {
		t.Fatal("a RootDSE with the AD capability OID must be a DC")
	}
	if c.DNSHostName != "dc01.corp.example.com" || c.Domain != "corp.example.com" ||
		c.Forest != "example.com" || c.Site != "HQ-Site" {
		t.Fatalf("names: %+v", c)
	}
	if c.DomainLevel == nil || *c.DomainLevel != 7 || c.ForestLevel == nil || *c.ForestLevel != 6 ||
		c.DCLevel == nil || *c.DCLevel != 10 {
		t.Fatalf("levels: %v %v %v", c.DomainLevel, c.ForestLevel, c.DCLevel)
	}
	if c.GlobalCatalog == nil || !*c.GlobalCatalog {
		t.Fatalf("global catalog: %v", c.GlobalCatalog)
	}
	if adLevelName(c.DomainLevel) != "Windows Server 2016" || adLevelName(c.DCLevel) != "Windows Server 2025" {
		t.Fatalf("level names: %q %q", adLevelName(c.DomainLevel), adLevelName(c.DCLevel))
	}
	var stored map[string][]string
	if err := json.Unmarshal(c.RootDSE, &stored); err != nil {
		t.Fatal(err)
	}
	if _, ok := stored["someOtherAttribute"]; ok {
		t.Fatal("unknown attributes must not be stored")
	}
	if v := stored["dnsHostName"]; len(v) != 1 {
		t.Fatalf("known attributes are stored under their canonical name: %v", stored)
	}

	// A directory without the AD capability (OpenLDAP, AD LDS) is not a DC.
	ldap := map[string][]string{
		"namingContexts":        {"dc=example,dc=org"},
		"supportedCapabilities": {"1.2.840.113556.1.4.1851"}, // AD LDS
	}
	if _, isDC := parseRootDSE(ldap); isDC {
		t.Fatal("a RootDSE without the AD capability OID must not be a DC")
	}

	// Oversized values are cut down to the bounds.
	big := dcRootDSE()
	big["namingContexts"] = make([]string, 500)
	big["vendorName"] = []string{strings.Repeat("x", 5000)}
	c, _ = parseRootDSE(big)
	_ = json.Unmarshal(c.RootDSE, &stored)
	if len(stored["namingContexts"]) != maxRootDSEValues || len(stored["vendorName"][0]) != maxRootDSEValueLen {
		t.Fatalf("bounds not applied: %d values, %d bytes", len(stored["namingContexts"]), len(stored["vendorName"][0]))
	}
}

func TestADNameHelpers(t *testing.T) {
	if got := dnToDomain("DC=AD,DC=Example,DC=COM"); got != "ad.example.com" {
		t.Errorf("dnToDomain = %q", got)
	}
	if got := siteFromServerName("CN=DC1,CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=x"); got != "Default-First-Site-Name" {
		t.Errorf("siteFromServerName = %q", got)
	}
	if got := siteFromServerName("CN=nothing"); got != "" {
		t.Errorf("siteFromServerName with no site = %q", got)
	}
	for in, want := range map[string]string{
		"DC01.Corp.Example.com.": "dc01.corp.example.com",
		"bad name; drop table":   "",
		"":                       "",
	} {
		if got := cleanDNSName(in); got != want {
			t.Errorf("cleanDNSName(%q) = %q, want %q", in, got, want)
		}
	}
	if adLevel("x") != nil || adLevel("99") != nil {
		t.Error("adLevel must reject non-numbers and out-of-range levels")
	}
}

// TestCollectorADScope runs the whole AD report path on a real database: an
// in-scope DC is recorded with its facts, an out-of-scope one is rejected, a
// non-AD directory is dropped, a DNS-advertised DC is recorded as advertised and
// never overwrites facts, and the agent's own host is accepted.
func TestCollectorADScope(t *testing.T) {
	_, m, operator, do := agentServer(t)
	pg := m.PG()

	task, err := m.CreateTask("ad discovery", "goal", nil, 0, 0)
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
		`{"token":"`+mint.Token+`","name":"ws1","host_info":{"hostname":"ws1","ips":["192.168.50.4"]}}`)
	var enr struct {
		AgentToken string `json:"agent_token"`
	}
	decodeBody(t, w, &enr)

	dse, _ := json.Marshal(dcRootDSE())
	ownDSE := dcRootDSE()
	ownDSE["dnsHostName"] = []string{"ws1.corp.example.com"}
	delete(ownDSE, "dnshostname")
	own, _ := json.Marshal(ownDSE)
	body := `{"controllers":[
		{"ip":"10.0.0.5","port":389,"source":"rootdse","attrs":` + string(dse) + `},
		{"ip":"8.8.8.8","port":389,"source":"rootdse","attrs":` + string(dse) + `},
		{"ip":"10.0.0.6","port":389,"source":"rootdse","attrs":{"namingContexts":["dc=example,dc=org"]}},
		{"ip":"10.0.0.5","port":389,"source":"dns-srv","host":"other.corp.example.com","domain":"corp.example.com"},
		{"ip":"10.0.0.7","port":389,"source":"dns-srv","host":"dc02.corp.example.com.","domain":"corp.example.com"},
		{"ip":"192.168.50.4","port":636,"source":"rootdse","attrs":` + string(own) + `},
		{"ip":"127.0.0.1","port":389,"source":"rootdse","attrs":` + string(dse) + `},
		{"ip":"10.0.0.8","port":389,"source":"guess"}
	]}`
	w = do("POST", "/api/host-agents/ad", enr.AgentToken, body)
	if w.Code != 200 {
		t.Fatalf("ad report: got %d: %s", w.Code, w.Body.String())
	}
	var rep struct {
		Recorded int `json:"recorded"`
		NotAD    int `json:"not_ad"`
		Rejected int `json:"rejected"`
		Skipped  int `json:"skipped"`
	}
	decodeBody(t, w, &rep)
	if rep.Recorded != 4 || rep.NotAD != 1 || rep.Rejected != 1 || rep.Skipped != 2 {
		t.Fatalf("counts: %+v, want recorded=4 not_ad=1 rejected=1 skipped=2", rep)
	}

	if w = do("POST", "/api/host-agents/ad", "sdxa_bogus", body); w.Code != 401 {
		t.Fatalf("bad bearer: expected 401, got %d", w.Code)
	}
	// The agent route is exempt from the operator session; the list route is not.
	if w = do("GET", "/api/tasks/"+task.ID+"/host-agents/ad", "", ""); w.Code != 401 {
		t.Fatalf("list without a session: expected 401, got %d", w.Code)
	}

	w = do("GET", "/api/tasks/"+task.ID+"/host-agents/ad", operator, "")
	if w.Code != 200 {
		t.Fatalf("list: got %d: %s", w.Code, w.Body.String())
	}
	var list struct {
		Controllers []struct {
			IP              string `json:"ip"`
			Port            int    `json:"port"`
			Source          string `json:"source"`
			Advertised      bool   `json:"advertised"`
			DNSHostName     string `json:"dns_host_name"`
			Domain          string `json:"domain"`
			Site            string `json:"site"`
			DomainLevelName string `json:"domain_level_name"`
		} `json:"controllers"`
	}
	decodeBody(t, w, &list)
	byIP := map[string]int{}
	for i, c := range list.Controllers {
		byIP[c.IP] = i
	}
	if len(list.Controllers) != 3 {
		t.Fatalf("expected 3 DCs (10.0.0.5, 10.0.0.7, own host), got %+v", list.Controllers)
	}
	dc := list.Controllers[byIP["10.0.0.5"]]
	if dc.Source != "rootdse" || !dc.Advertised || dc.DNSHostName != "dc01.corp.example.com" ||
		dc.Site != "HQ-Site" || dc.DomainLevelName != "Windows Server 2016" {
		t.Fatalf("10.0.0.5: the DNS report must mark it advertised without overwriting its facts: %+v", dc)
	}
	adv := list.Controllers[byIP["10.0.0.7"]]
	if adv.Source != "dns-srv" || !adv.Advertised || adv.DNSHostName != "dc02.corp.example.com" || adv.Domain != "corp.example.com" {
		t.Fatalf("10.0.0.7: %+v", adv)
	}
	if _, ok := byIP["192.168.50.4"]; !ok {
		t.Fatal("the agent's own host must be accepted outside the allow scope")
	}
	if _, ok := byIP["8.8.8.8"]; ok {
		t.Fatal("an out-of-scope host must never be recorded")
	}

	// A later RootDSE for the advertised-only host fills in its facts.
	dc2 := dcRootDSE()
	dc2["dnshostname"] = []string{"dc02.corp.example.com"}
	b2, _ := json.Marshal(dc2)
	w = do("POST", "/api/host-agents/ad", enr.AgentToken,
		`{"controllers":[{"ip":"10.0.0.7","port":3268,"source":"rootdse","attrs":`+string(b2)+`}]}`)
	decodeBody(t, w, &rep)
	if rep.Recorded != 1 {
		t.Fatalf("second report: %+v", rep)
	}
	w = do("GET", "/api/tasks/"+task.ID+"/host-agents/ad", operator, "")
	decodeBody(t, w, &list)
	for _, c := range list.Controllers {
		if c.IP == "10.0.0.7" && (c.Source != "rootdse" || !c.Advertised || c.Port != 3268) {
			t.Fatalf("10.0.0.7 after its RootDSE: %+v", c)
		}
	}

	// The DC's name is bound to its address in the asset graph.
	w = do("GET", "/api/assets?type=ip", operator, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "dc01.corp.example.com") {
		t.Fatalf("expected the DC's DNS name bound to its IP asset: %d %s", w.Code, w.Body.String())
	}
}

// TestCollectorADNoScope confirms a task with no allow scope records only the
// agent's own host.
func TestCollectorADNoScope(t *testing.T) {
	_, m, operator, do := agentServer(t)
	task, err := m.CreateTask("ad no scope", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	w := do("POST", "/api/tasks/"+task.ID+"/host-agents/token", operator, `{}`)
	var mint struct {
		Token string `json:"token"`
	}
	decodeBody(t, w, &mint)
	w = do("POST", "/api/host-agents/enroll", "",
		`{"token":"`+mint.Token+`","name":"dc","host_info":{"ips":["10.1.1.1"]}}`)
	var enr struct {
		AgentToken string `json:"agent_token"`
	}
	decodeBody(t, w, &enr)
	dse, _ := json.Marshal(dcRootDSE())
	w = do("POST", "/api/host-agents/ad", enr.AgentToken, `{"controllers":[
		{"ip":"10.1.1.1","port":389,"source":"rootdse","attrs":`+string(dse)+`},
		{"ip":"10.1.1.2","port":389,"source":"rootdse","attrs":`+string(dse)+`}]}`)
	var rep struct {
		Recorded int `json:"recorded"`
		Rejected int `json:"rejected"`
	}
	decodeBody(t, w, &rep)
	if rep.Recorded != 1 || rep.Rejected != 1 {
		t.Fatalf("with no allow scope only the own host is recorded: %+v", rep)
	}
}
