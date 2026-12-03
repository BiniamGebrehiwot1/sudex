package main

import (
	"context"
	"log"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Active Directory discovery (PR4). A host that the posture scan or the sweep
// found with a directory port open (LDAP 389, global catalog 3268, or their TLS
// variants 636/3269) gets one anonymous RootDSE query. The answer says whether it
// is a domain controller, which domain and forest it serves, its DNS host name and
// its functional levels. The collector reports the raw attributes and the server
// decides what they mean.
//
// Scope: the agent only queries hosts it already scanned with permission (its own
// host, or the in-scope targets the server handed out). With -ad-srv it also asks
// DNS which domain controllers each discovered domain advertises
// (_ldap._tcp.dc._msdcs.<domain>). Those are reported, not queried: the server
// marks the ones it already knows as advertised and records the others only when
// they are inside the task's scope.

// ldapProbe is one directory port and whether it speaks TLS from the first byte.
type ldapProbe struct {
	port int
	tls  bool
}

// ldapProbeOrder is the order in which a host's open directory ports are tried:
// plain LDAP first, then the global catalog, then the TLS variants. One host is
// queried on one port only.
var ldapProbeOrder = []ldapProbe{{389, false}, {3268, false}, {636, true}, {3269, true}}

// adConfig holds the AD discovery parameters.
type adConfig struct {
	enabled bool
	srv     bool
	timeout time.Duration
}

// adController is one directory server the agent reports. Source "rootdse" means
// the agent queried it and Attrs holds the answer; "dns-srv" means DNS advertises
// it as a domain controller of Domain and it was not queried.
type adController struct {
	IP     string              `json:"ip"`
	Port   int                 `json:"port"`
	Source string              `json:"source"`
	Host   string              `json:"host,omitempty"`
	Domain string              `json:"domain,omitempty"`
	Attrs  map[string][]string `json:"attrs,omitempty"`
}

// ldapCandidate is a host to query and the probe to use.
type ldapCandidate struct {
	ip    string
	probe ldapProbe
}

// ldapCandidates picks, for each address with a directory port open, the first
// port in ldapProbeOrder. The result is sorted by address.
func ldapCandidates(open []openService) []ldapCandidate {
	ports := map[string]map[int]bool{}
	for _, o := range open {
		if ports[o.IP] == nil {
			ports[o.IP] = map[int]bool{}
		}
		ports[o.IP][o.Port] = true
	}
	var out []ldapCandidate
	for ip, set := range ports {
		for _, p := range ldapProbeOrder {
			if set[p.port] {
				out = append(out, ldapCandidate{ip: ip, probe: p})
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ip < out[j].ip })
	return out
}

// namingContextToDomain turns "DC=ad,DC=example,DC=com" into "ad.example.com".
// A DN with no DC components gives "".
func namingContextToDomain(dn string) string {
	var labels []string
	for _, rdn := range strings.Split(dn, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(rdn), "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "DC") && strings.TrimSpace(v) != "" {
			labels = append(labels, strings.ToLower(strings.TrimSpace(v)))
		}
	}
	return strings.Join(labels, ".")
}

// first returns the first value of an attribute, or "".
func first(vals []string) string {
	if len(vals) == 0 {
		return ""
	}
	return vals[0]
}

// resolver is the DNS lookups the SRV discovery needs, so tests can stub them.
type resolver interface {
	LookupSRV(ctx context.Context, service, proto, name string) (string, []*net.SRV, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// discoverAdvertisedDCs asks DNS which domain controllers each domain advertises
// and resolves them to addresses. Lookup failures are skipped: a domain whose
// records the agent's resolver cannot see simply contributes nothing.
func discoverAdvertisedDCs(ctx context.Context, res resolver, domains []string) []adController {
	var out []adController
	seen := map[string]bool{}
	for _, d := range domains {
		_, srvs, err := res.LookupSRV(ctx, "ldap", "tcp", "dc._msdcs."+d)
		if err != nil {
			log.Printf("ad: no DC SRV records for %s: %v", d, err)
			continue
		}
		for _, s := range srvs {
			host := strings.TrimSuffix(strings.ToLower(s.Target), ".")
			addrs, err := res.LookupHost(ctx, host)
			if err != nil {
				continue
			}
			for _, a := range addrs {
				ip, err := net.ResolveIPAddr("ip", a)
				if err != nil || ip.IP.IsLoopback() {
					continue
				}
				key := ip.IP.String() + "/" + d
				if seen[key] {
					continue
				}
				seen[key] = true
				out = append(out, adController{IP: ip.IP.String(), Port: int(s.Port), Source: "dns-srv", Host: host, Domain: d})
			}
		}
	}
	return out
}

// probeAD queries the RootDSE of every host in open that has a directory port
// open, optionally discovers the DCs each found domain advertises in DNS, and
// reports what it found. A run that finds nothing reports nothing.
func (c *client) probeAD(st *state, open []openService) error {
	cands := ldapCandidates(open)
	if len(cands) == 0 {
		return nil
	}
	var found []adController
	queried := map[string]bool{}
	domains := map[string]bool{}
	for _, cand := range cands {
		addr := net.JoinHostPort(cand.ip, strconv.Itoa(cand.probe.port))
		attrs, err := queryRootDSE(addr, cand.probe.tls, c.ad.timeout)
		if err != nil {
			log.Printf("ad: RootDSE query of %s failed: %v", addr, err)
			continue
		}
		queried[cand.ip] = true
		found = append(found, adController{IP: cand.ip, Port: cand.probe.port, Source: "rootdse", Attrs: attrs})
		if d := namingContextToDomain(first(attrs["defaultNamingContext"])); d != "" {
			domains[d] = true
		}
	}
	if c.ad.srv && len(domains) > 0 {
		names := make([]string, 0, len(domains))
		for d := range domains {
			names = append(names, d)
		}
		sort.Strings(names)
		ctx, cancel := context.WithTimeout(context.Background(), 4*c.ad.timeout)
		// Advertised DCs that were also queried are reported too: the server then
		// marks them advertised without touching the facts the query recorded.
		found = append(found, discoverAdvertisedDCs(ctx, net.DefaultResolver, names)...)
		cancel()
	}
	if len(found) == 0 {
		return nil
	}
	var resp struct {
		OK       bool `json:"ok"`
		Recorded int  `json:"recorded"`
		NotAD    int  `json:"not_ad"`
		Rejected int  `json:"rejected"`
		Skipped  int  `json:"skipped"`
	}
	if err := c.post("/api/host-agents/ad", st.AgentToken, map[string]any{"controllers": found}, &resp); err != nil {
		return err
	}
	log.Printf("ad: %d directory hosts queried, %d reported, %d recorded as DCs, %d not AD, %d out-of-scope rejected",
		len(queried), len(found), resp.Recorded, resp.NotAD, resp.Rejected)
	return nil
}
