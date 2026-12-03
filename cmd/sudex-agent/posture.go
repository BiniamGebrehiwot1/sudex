package main

import (
	"log"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Host-posture scan (PR2): the collector's first real capability. It connect-scans
// THIS host's own non-loopback addresses across a port set and reports the open
// ports to sudex, which folds them into the task's asset graph. It is a plain TCP
// connect probe of the host the agent runs on — no third-party targets — with
// bounded concurrency and short timeouts. Scanning other in-scope hosts is the
// scope-gated sweep in sweep.go, which reuses this scanner on server-chosen targets.

// defaultPorts is a Windows / Active-Directory-oriented TCP port set plus the
// common service ports a collector is most likely to find open on a server.
const defaultPorts = "21,22,23,25,53,80,88,110,135,139,143,389,443,445,464,587,636,993,995," +
	"1433,1521,2049,3268,3269,3306,3389,5432,5433,5985,5986,6379,8000,8080,8443,8888,9389,9443,27017"

// scanConfig holds the host-posture scan parameters.
type scanConfig struct {
	enabled     bool
	ports       []int
	timeout     time.Duration
	concurrency int
}

// openService is one open TCP port found on the host.
type openService struct {
	IP   string `json:"ip"`
	Port int    `json:"port"`
}

// parsePorts turns "22,80,8000-8010" into a sorted, de-duplicated port list.
// Invalid tokens are skipped; an empty or all-invalid input yields an empty list.
func parsePorts(s string) []int {
	seen := map[int]bool{}
	for _, tok := range strings.Split(s, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if lo, hi, isRange := strings.Cut(tok, "-"); isRange {
			a, err1 := strconv.Atoi(strings.TrimSpace(lo))
			b, err2 := strconv.Atoi(strings.TrimSpace(hi))
			if err1 != nil || err2 != nil || a < 1 || b > 65535 || a > b {
				continue
			}
			for p := a; p <= b; p++ {
				seen[p] = true
			}
			continue
		}
		if p, err := strconv.Atoi(tok); err == nil && p >= 1 && p <= 65535 {
			seen[p] = true
		}
	}
	out := make([]int, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

// scanHost connect-scans the given addresses across the configured ports and
// returns the open ones, sorted. Bounded by concurrency; each probe uses timeout.
func (sc scanConfig) scanHost(ips []string) []openService {
	type target struct {
		ip   string
		port int
	}
	conc := sc.concurrency
	if conc < 1 {
		conc = 1
	}
	in := make(chan target)
	var (
		mu   sync.Mutex
		open []openService
		wg   sync.WaitGroup
	)
	for i := 0; i < conc; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := net.Dialer{Timeout: sc.timeout}
			for t := range in {
				conn, err := d.Dial("tcp", net.JoinHostPort(t.ip, strconv.Itoa(t.port)))
				if err != nil {
					continue
				}
				_ = conn.Close()
				mu.Lock()
				open = append(open, openService{IP: t.ip, Port: t.port})
				mu.Unlock()
			}
		}()
	}
	for _, ip := range ips {
		for _, p := range sc.ports {
			in <- target{ip, p}
		}
	}
	close(in)
	wg.Wait()
	sort.Slice(open, func(i, j int) bool {
		if open[i].IP != open[j].IP {
			return open[i].IP < open[j].IP
		}
		return open[i].Port < open[j].Port
	})
	return open
}

// reportPosture scans this host and reports its open services to sudex. It
// returns the open services even when the report fails, so the AD query can use them.
func (c *client) reportPosture(st *state) ([]openService, error) {
	hi := gatherHostInfo()
	open := c.scan.scanHost(hi.IPs)
	body := map[string]any{"os": hi.OS, "listening": open}
	var resp struct {
		OK       bool `json:"ok"`
		Ingested int  `json:"ingested"`
		Skipped  int  `json:"skipped"`
	}
	if err := c.post("/api/host-agents/posture", st.AgentToken, body, &resp); err != nil {
		return open, err
	}
	log.Printf("posture: %d ports x %d addrs scanned, %d open, %d ingested",
		len(c.scan.ports), len(hi.IPs), len(open), resp.Ingested)
	return open, nil
}
