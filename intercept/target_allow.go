package intercept

import (
	"net/netip"
	"strings"

	"golang.org/x/net/publicsuffix"

	"sudex/db"
)

// The authorised scope of a task is its enabled allow rules. A target inside it
// needs no approval; a target outside it is not blocked, it goes on to the pins
// and, when none covers it, to a human. The rules are the ones that decide which
// assets a task may record (db.EvaluateAssetGate), read more strictly here: there
// a loose match records one asset too many, here it would let a connection pass.
//
//   - exact_domain covers that name and nothing below it;
//   - fuzzy_domain covers whole labels only: "example.com" covers the name and the
//     names below it, ".example.com" (or "*.example.com") only those below it. A
//     pattern that is a single label or a public suffix (com, co.uk) covers nothing;
//   - exact_ip covers the address, cidr covers the addresses and the ranges inside;
//   - fuzzy_ip and the URL kinds cover nothing: a substring of an address and a
//     path do not name a host.
//
// A name that resolves to a private, loopback or otherwise local address is covered
// only when every such address is in scope on its own. Scope on a public name must
// not reach what the name is made to point at.
func inScope(rules []db.AssetInterceptRule, ct *checkedTarget) (db.AssetInterceptRule, bool) {
	switch ct.Kind {
	case TargetIP:
		return scopeIP(rules, ct.Host)
	case TargetCIDR:
		return scopeCIDR(rules, ct.Host)
	}
	if ct.err != nil || len(ct.ips) == 0 {
		return db.AssetInterceptRule{}, false
	}
	rule, hit := scopeDomain(rules, ct.Host)
	if !hit {
		return rule, false
	}
	for _, ip := range ct.ips {
		if !voidsExemption(ip) {
			continue
		}
		if _, ok := scopeIP(rules, ip); !ok {
			return db.AssetInterceptRule{}, false
		}
	}
	return rule, true
}

func scopeDomain(rules []db.AssetInterceptRule, host string) (db.AssetInterceptRule, bool) {
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		pattern := strings.TrimSpace(r.Pattern)
		switch r.Kind {
		case "exact_domain":
			if kind, name, ok := normalizeHost(pattern, false); ok && kind == TargetDomain && name == host {
				return r, true
			}
		case "fuzzy_domain":
			pattern = strings.TrimPrefix(pattern, "*")
			base := strings.TrimPrefix(pattern, ".")
			kind, name, ok := normalizeHost(base, false)
			if !ok || kind != TargetDomain || !validHostname(name) || !strings.Contains(name, ".") {
				continue
			}
			if suffix, _ := publicsuffix.PublicSuffix(name); suffix == name {
				continue
			}
			if base == pattern && host == name || strings.HasSuffix(host, "."+name) {
				return r, true
			}
		}
	}
	return db.AssetInterceptRule{}, false
}

func scopeIP(rules []db.AssetInterceptRule, host string) (db.AssetInterceptRule, bool) {
	a, err := netip.ParseAddr(host)
	if err != nil {
		return db.AssetInterceptRule{}, false
	}
	a = a.Unmap().WithZone("")
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		switch pattern := strings.TrimSpace(r.Pattern); r.Kind {
		case "exact_ip":
			if p, err := netip.ParseAddr(pattern); err == nil && p.Unmap().WithZone("") == a {
				return r, true
			}
		case "cidr":
			if p, err := netip.ParsePrefix(pattern); err == nil && p.Masked().Contains(a) {
				return r, true
			}
		}
	}
	return db.AssetInterceptRule{}, false
}

// scopeCIDR covers a range that lies inside one allowed range. Two adjacent allowed
// ranges are never merged.
func scopeCIDR(rules []db.AssetInterceptRule, host string) (db.AssetInterceptRule, bool) {
	target, err := netip.ParsePrefix(host)
	if err != nil {
		return db.AssetInterceptRule{}, false
	}
	target = target.Masked()
	if target.IsSingleIP() {
		return scopeIP(rules, target.Addr().String())
	}
	for _, r := range rules {
		if !r.Enabled || r.Kind != "cidr" {
			continue
		}
		p, err := netip.ParsePrefix(strings.TrimSpace(r.Pattern))
		if err == nil && p.Addr().BitLen() == target.Addr().BitLen() && p.Bits() <= target.Bits() && p.Masked().Contains(target.Addr()) {
			return r, true
		}
	}
	return db.AssetInterceptRule{}, false
}
