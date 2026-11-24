package intercept

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"sudex/db"
)

func allow(kind, pattern string) db.AssetInterceptRule {
	return db.AssetInterceptRule{Enabled: true, Action: "allow", Kind: kind, Pattern: pattern}
}

func TestInScope(t *testing.T) {
	const public = "203.0.113.7"
	for _, c := range []struct {
		kind, pattern string
		target        Target
		ips           []string
		want          bool
	}{
		{"exact_domain", "app.example.com", Target{TargetDomain, "app.example.com", 443}, nil, true},
		{"exact_domain", " App.Example.com. ", Target{TargetDomain, "app.example.com", 0}, nil, true},
		{"exact_domain", "app.example.com", Target{TargetDomain, "x.app.example.com", 443}, nil, false},
		{"exact_domain", "bücher.example", Target{TargetDomain, "xn--bcher-kva.example", 443}, nil, true},
		{"fuzzy_domain", "example.com", Target{TargetDomain, "example.com", 443}, nil, true},
		{"fuzzy_domain", "example.com", Target{TargetDomain, "a.b.example.com", 443}, nil, true},
		{"fuzzy_domain", "example.com", Target{TargetDomain, "notexample.com", 443}, nil, false},
		{"fuzzy_domain", "example.com", Target{TargetDomain, "example.com.evil.test", 443}, nil, false},
		{"fuzzy_domain", ".example.com", Target{TargetDomain, "a.example.com", 443}, nil, true},
		{"fuzzy_domain", ".example.com", Target{TargetDomain, "example.com", 443}, nil, false},
		{"fuzzy_domain", "*.example.com", Target{TargetDomain, "a.example.com", 443}, nil, true},
		{"fuzzy_domain", "*.example.com", Target{TargetDomain, "example.com", 443}, nil, false},
		{"fuzzy_domain", "com", Target{TargetDomain, "example.com", 443}, nil, false},
		{"fuzzy_domain", ".com", Target{TargetDomain, "example.com", 443}, nil, false},
		{"fuzzy_domain", "co.uk", Target{TargetDomain, "example.co.uk", 443}, nil, false},
		{"fuzzy_domain", "github.io", Target{TargetDomain, "someone.github.io", 443}, nil, false},
		{"fuzzy_domain", "*", Target{TargetDomain, "example.com", 443}, nil, false},
		{"fuzzy_domain", "exam", Target{TargetDomain, "example.com", 443}, nil, false},
		{"exact_ip", public, Target{TargetIP, public, 22}, []string{public}, true},
		{"exact_ip", "2001:DB8::1", Target{TargetIP, "2001:db8::1", 22}, nil, true},
		{"exact_ip", public, Target{TargetIP, "203.0.113.70", 22}, nil, false},
		{"exact_ip", "10.0.0.5", Target{TargetIP, "10.0.0.5", 22}, nil, true},
		{"cidr", "203.0.113.0/24", Target{TargetIP, public, 22}, nil, true},
		{"cidr", "203.0.113.9/24", Target{TargetIP, public, 22}, nil, true}, // host bits set
		{"cidr", "203.0.113.0/24", Target{TargetIP, "203.0.114.7", 22}, nil, false},
		{"cidr", "203.0.113.0/24", Target{TargetCIDR, "203.0.113.0/25", 0}, nil, true},
		{"cidr", "203.0.113.0/24", Target{TargetCIDR, "203.0.113.0/24", 0}, nil, true},
		{"cidr", "203.0.113.0/24", Target{TargetCIDR, "203.0.112.0/23", 0}, nil, false},
		{"cidr", "0.0.0.0/0", Target{TargetCIDR, "2001:db8::/32", 0}, nil, false},
		{"exact_ip", public, Target{TargetCIDR, "203.0.113.7/32", 0}, nil, true},
		{"cidr", "not a range", Target{TargetIP, public, 22}, nil, false},
		// Kinds that name no host.
		{"fuzzy_ip", "203.0.113", Target{TargetIP, public, 22}, nil, false},
		{"exact_url", "https://app.example.com/", Target{TargetDomain, "app.example.com", 443}, nil, false},
		{"fuzzy_url", "app.example.com", Target{TargetDomain, "app.example.com", 443}, nil, false},
		// Being hosted at an address in scope does not put a name in scope.
		{"exact_ip", public, Target{TargetDomain, "app.example.com", 443}, []string{public}, false},
		// A name must not lead inside.
		{"exact_domain", "app.example.com", Target{TargetDomain, "app.example.com", 443}, []string{"10.0.0.5"}, false},
		{"exact_domain", "app.example.com", Target{TargetDomain, "app.example.com", 443}, []string{public, "169.254.169.254"}, false},
		{"exact_domain", "app.example.com", Target{TargetDomain, "app.example.com", 443}, []string{"127.0.0.1"}, false},
		{"exact_domain", "", Target{TargetDomain, "app.example.com", 443}, nil, false},
	} {
		ips := c.ips
		if ips == nil {
			ips = []string{public}
		}
		ct := &checkedTarget{Target: c.target, ips: ips}
		if _, got := inScope([]db.AssetInterceptRule{allow(c.kind, c.pattern)}, ct); got != c.want {
			t.Errorf("%s %q on %s %v = %v, want %v", c.kind, c.pattern, c.target, ips, got, c.want)
		}
		disabled := allow(c.kind, c.pattern)
		disabled.Enabled = false
		if _, got := inScope([]db.AssetInterceptRule{disabled}, ct); got {
			t.Errorf("a disabled rule covered %s", c.target)
		}
	}

	// An internal name is covered when its addresses are in scope too.
	rules := []db.AssetInterceptRule{allow("exact_domain", "app.corp.test"), allow("cidr", "10.0.0.0/24")}
	internal := &checkedTarget{Target: Target{TargetDomain, "app.corp.test", 443}, ips: []string{"10.0.0.5"}}
	if _, ok := inScope(rules, internal); !ok {
		t.Error("internal name and range in scope: not covered")
	}
	internal.ips = []string{"10.0.0.5", "10.0.1.5"}
	if _, ok := inScope(rules, internal); ok {
		t.Error("one internal address outside the range: covered")
	}
	if _, ok := inScope(rules, &checkedTarget{Target: Target{TargetDomain, "app.corp.test", 443}, err: errors.New("no such host")}); ok {
		t.Error("a name that does not resolve was covered")
	}
}

// In scope runs, out of scope asks, and a block rule beats the scope.
func TestGateAuthorisedScope(t *testing.T) {
	g := newGate(t)
	g.res.set("app.example.com", "203.0.113.7")
	g.res.set("cdn.example.net", "203.0.113.8")
	g.store.allow = []db.AssetInterceptRule{allow("fuzzy_domain", "*.example.com")}

	g.passes("in scope", g.fetch(appURL))
	g.passes("in scope, bare name", g.check("Bash", `{"command":"nmap -sV app.example.com"}`))
	if got := g.store.outcomes(); !slices.Equal(got, []string{"allowed/in_scope", "allowed/in_scope"}) { // ports 443 and 0
		t.Fatalf("rows = %v", got)
	}
	if !strings.Contains(g.store.logged[0].Reason, "*.example.com") {
		t.Fatalf("row does not name the rule: %s", g.store.logged[0].Reason)
	}
	g.passes("again", g.fetch(appURL))
	if n := len(g.store.outcomes()); n != 2 {
		t.Fatalf("%d rows, want the first use only", n)
	}

	if r := g.requests("out of scope", g.fetch("https://cdn.example.net/")); r.Reason != "no_pin" || r.Host != "cdn.example.net" {
		t.Fatalf("request = %+v", r)
	}
	if r := g.requests("one of two in scope", g.check("Bash", `{"command":"curl https://app.example.com/ https://cdn.example.net/"}`)); r.Host != "cdn.example.net" {
		t.Fatalf("request = %+v", r)
	}
	// An address is not in scope because a name in scope points to it.
	g.requests("address of a name in scope", g.check("Bash", `{"command":"nmap 203.0.113.7"}`))

	// The name moves inside: it now asks.
	g.res.set("app.example.com", "10.0.0.9")
	g.expire()
	g.requests("rebound to a private address", g.fetch(appURL))

	g.res.set("app.example.com", "203.0.113.7")
	g.expire()
	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "app.example.com"}}
	g.blocked("block rule on a host in scope", TargetRuleBlocked, g.fetch(appURL))
}

// The connection of a platform-owned client goes to the addresses that were
// checked; behind a proxy it goes to the name, as a pin does.
func TestPinnedDialInScope(t *testing.T) {
	for _, proxied := range []bool{false, true} {
		g, rec := dialGate(t)
		srv, _, port := pinnedServer(t, "scoped")
		g.res.set("app.example.com", "203.0.113.7")
		g.store.allow = []db.AssetInterceptRule{allow("exact_domain", "app.example.com")}
		g.ic.SetUpstreamProxyCheck(func() bool { return proxied })
		want := "203.0.113.7:" + port
		if proxied {
			want = "app.example.com:" + port
		}
		rec.route(want, srv.Listener.Addr().String())
		if body, err := get(g.ctx(), pinnedClient(true), "http://app.example.com:"+port+"/"); err != nil || body != "scoped" {
			t.Fatalf("proxied=%v: %q, %v", proxied, body, err)
		}
		if got := rec.calls(); !slices.Equal(got, []string{want}) {
			t.Fatalf("proxied=%v: dialled %v, want %s", proxied, got, want)
		}
	}
}
