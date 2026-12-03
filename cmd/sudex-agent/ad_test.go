package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"testing"
	"time"
)

// adRootDSE is a trimmed RootDSE as a Windows Server 2016 domain controller
// returns it.
var adRootDSE = map[string][]string{
	"defaultNamingContext":          {"DC=corp,DC=example,DC=com"},
	"rootDomainNamingContext":       {"DC=corp,DC=example,DC=com"},
	"dnsHostName":                   {"DC01.corp.example.com"},
	"domainFunctionality":           {"7"},
	"forestFunctionality":           {"7"},
	"domainControllerFunctionality": {"7"},
	"isGlobalCatalogReady":          {"TRUE"},
	"supportedLDAPVersion":          {"3", "2"},
	"supportedCapabilities":         {"1.2.840.113556.1.4.800", "1.2.840.113556.1.4.1791"},
}

// encodeEntry builds a SearchResultEntry LDAPMessage for attrs.
func encodeEntry(msgID int, attrs map[string][]string) []byte {
	var list []byte
	for name, vals := range attrs {
		var set []byte
		for _, v := range vals {
			set = append(set, berTLV(berOctetString, []byte(v))...)
		}
		list = append(list, berTLV(berSequence, concat(berTLV(berOctetString, []byte(name)), berTLV(berSet, set)))...)
	}
	entry := concat(berTLV(berOctetString, nil), berTLV(berSequence, list))
	return berTLV(berSequence, concat(berUint(berInteger, msgID), berTLV(ldapSearchResEntry, entry)))
}

// encodeDone builds a SearchResultDone LDAPMessage with the given result code.
func encodeDone(msgID, code int, diag string) []byte {
	res := concat(berUint(berEnumerated, code), berTLV(berOctetString, nil), berTLV(berOctetString, []byte(diag)))
	return berTLV(berSequence, concat(berUint(berInteger, msgID), berTLV(ldapSearchResDone, res)))
}

// fakeLDAP serves one RootDSE search on a loopback port. It checks the request is
// a base-object search of the empty DN and answers with attrs and resultCode.
// The decoded request attribute list is sent on reqAttrs.
func fakeLDAP(t *testing.T, attrs map[string][]string, resultCode int) (addr string, reqAttrs chan []string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	reqAttrs = make(chan []string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		tag, msg, err := readTLV(r, maxLDAPMessage)
		if err != nil || tag != berSequence {
			return
		}
		_, _, rest, _ := splitTLV(msg)     // message id
		op, search, _, _ := splitTLV(rest) // SearchRequest
		if op != ldapSearchRequest {
			return
		}
		tag, base, rest, _ := splitTLV(search)
		if tag != berOctetString || len(base) != 0 {
			return
		}
		for i := 0; i < 6; i++ { // scope, deref, size, time, typesOnly, filter
			_, _, rest, _ = splitTLV(rest)
		}
		_, al, _, _ := splitTLV(rest)
		var names []string
		for len(al) > 0 {
			var v []byte
			_, v, al, _ = splitTLV(al)
			names = append(names, string(v))
		}
		reqAttrs <- names
		if resultCode == 0 {
			_, _ = conn.Write(encodeEntry(1, attrs))
		}
		_, _ = conn.Write(encodeDone(1, resultCode, "no"))
		_, _, _ = readTLV(r, maxLDAPMessage) // the unbind
	}()
	return ln.Addr().String(), reqAttrs
}

func TestQueryRootDSE(t *testing.T) {
	addr, reqAttrs := fakeLDAP(t, adRootDSE, 0)
	got, err := queryRootDSE(addr, false, 2*time.Second)
	if err != nil {
		t.Fatalf("queryRootDSE: %v", err)
	}
	if !reflect.DeepEqual(got, adRootDSE) {
		t.Fatalf("attrs = %v, want %v", got, adRootDSE)
	}
	if names := <-reqAttrs; !reflect.DeepEqual(names, rootDSEAttrs) {
		t.Fatalf("request attrs = %v, want %v", names, rootDSEAttrs)
	}
}

func TestQueryRootDSEErrorResult(t *testing.T) {
	addr, _ := fakeLDAP(t, nil, 1) // operationsError
	if _, err := queryRootDSE(addr, false, 2*time.Second); err == nil {
		t.Fatal("expected an error for a non-zero result code")
	}
}

func TestQueryRootDSENotLDAP(t *testing.T) {
	// A server that answers with something that is not BER (an HTTP banner).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		conn.Close()
	}()
	if _, err := queryRootDSE(ln.Addr().String(), false, 2*time.Second); err == nil {
		t.Fatal("expected an error for a non-LDAP answer")
	}
}

func TestBERLengthLongForm(t *testing.T) {
	big := make([]byte, 300)
	enc := berTLV(berOctetString, big)
	tag, val, rest, err := splitTLV(enc)
	if err != nil || tag != berOctetString || len(val) != 300 || len(rest) != 0 {
		t.Fatalf("round trip of a 300-byte value: tag=%x len=%d rest=%d err=%v", tag, len(val), len(rest), err)
	}
	if n, err := berInt(berUint(berInteger, 200)[2:]); err != nil || n != 200 {
		t.Fatalf("berInt(200) = %d, %v", n, err)
	}
	if _, _, _, err := splitTLV([]byte{berOctetString, 0x05, 'a'}); err == nil {
		t.Fatal("a truncated element must be an error")
	}
}

func TestNamingContextToDomain(t *testing.T) {
	cases := map[string]string{
		"DC=corp,DC=example,DC=com":        "corp.example.com",
		"dc=AD, dc=Example ,dc=COM":        "ad.example.com",
		"CN=Configuration,DC=corp,DC=test": "corp.test",
		"o=example":                        "",
		"":                                 "",
	}
	for in, want := range cases {
		if got := namingContextToDomain(in); got != want {
			t.Errorf("namingContextToDomain(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLDAPCandidates(t *testing.T) {
	open := []openService{
		{IP: "10.0.0.5", Port: 445},
		{IP: "10.0.0.5", Port: 636},
		{IP: "10.0.0.5", Port: 389},  // plain LDAP wins over LDAPS
		{IP: "10.0.0.6", Port: 3269}, // only GC over TLS
		{IP: "10.0.0.7", Port: 80},   // no directory port
	}
	got := ldapCandidates(open)
	want := []ldapCandidate{
		{ip: "10.0.0.5", probe: ldapProbe{389, false}},
		{ip: "10.0.0.6", probe: ldapProbe{3269, true}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("candidates = %+v, want %+v", got, want)
	}
}

// stubResolver answers SRV and host lookups from maps.
type stubResolver struct {
	srv   map[string][]*net.SRV
	hosts map[string][]string
}

func (r stubResolver) LookupSRV(_ context.Context, service, proto, name string) (string, []*net.SRV, error) {
	key := "_" + service + "._" + proto + "." + name
	if s, ok := r.srv[key]; ok {
		return key, s, nil
	}
	return "", nil, errors.New("no such host")
}

func (r stubResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	if a, ok := r.hosts[host]; ok {
		return a, nil
	}
	return nil, errors.New("no such host")
}

func TestDiscoverAdvertisedDCs(t *testing.T) {
	res := stubResolver{
		srv: map[string][]*net.SRV{
			"_ldap._tcp.dc._msdcs.corp.example.com": {
				{Target: "DC01.corp.example.com.", Port: 389},
				{Target: "dc02.corp.example.com.", Port: 389},
			},
		},
		hosts: map[string][]string{
			"dc01.corp.example.com": {"10.0.0.5"},
			"dc02.corp.example.com": {"10.0.9.9", "127.0.0.1"}, // loopback dropped
		},
	}
	got := discoverAdvertisedDCs(context.Background(), res, []string{"corp.example.com", "missing.test"})
	want := []adController{
		{IP: "10.0.0.5", Port: 389, Source: "dns-srv", Host: "dc01.corp.example.com", Domain: "corp.example.com"},
		{IP: "10.0.9.9", Port: 389, Source: "dns-srv", Host: "dc02.corp.example.com", Domain: "corp.example.com"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("advertised = %+v, want %+v", got, want)
	}
}

// TestProbeADReports runs probeAD against a fake directory and a fake sudex and
// checks the RootDSE reaches the report.
func TestProbeADReports(t *testing.T) {
	addr, _ := fakeLDAP(t, adRootDSE, 0)
	host, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)
	// The fake listens on a random port; point the plain-LDAP probe at it.
	saved := ldapProbeOrder
	ldapProbeOrder = []ldapProbe{{port, false}}
	defer func() { ldapProbeOrder = saved }()

	var got struct {
		Controllers []adController `json:"controllers"`
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/host-agents/ad", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sdxa_x" {
			w.WriteHeader(401)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "recorded": 1})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := &client{base: srv.URL, http: srv.Client(), ad: adConfig{enabled: true, timeout: 2 * time.Second}}
	if err := c.probeAD(&state{AgentToken: "sdxa_x"}, []openService{{IP: host, Port: port}}); err != nil {
		t.Fatalf("probeAD: %v", err)
	}
	if len(got.Controllers) != 1 {
		t.Fatalf("expected one controller in the report, got %+v", got.Controllers)
	}
	dc := got.Controllers[0]
	if dc.IP != host || dc.Port != port || dc.Source != "rootdse" || first(dc.Attrs["dnsHostName"]) != "DC01.corp.example.com" {
		t.Fatalf("unexpected report: %+v", dc)
	}
}

// TestProbeADNothingOpen confirms a run with no directory ports posts nothing.
func TestProbeADNothingOpen(t *testing.T) {
	posted := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { posted = true }))
	defer srv.Close()
	c := &client{base: srv.URL, http: srv.Client(), ad: adConfig{enabled: true, timeout: time.Second}}
	if err := c.probeAD(&state{AgentToken: "x"}, []openService{{IP: "10.0.0.1", Port: 445}}); err != nil {
		t.Fatal(err)
	}
	if posted {
		t.Fatal("probeAD posted a report with no directory hosts")
	}
}
