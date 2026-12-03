// Samba domain controllers serve LDAPS with a self-signed certificate whose serial
// number is negative, which Go refuses to parse by default. The agent only reads
// the public RootDSE over that connection and does not verify the certificate,
// so it accepts such certificates.

//go:debug x509negativeserial=1

// Command sudex-agent is the lightweight host collector agent. It is dropped on an
// in-scope host, trades an operator-minted enrollment token for a task-scoped
// bearer (PR1), registers the host's own facts into the task's asset graph, and
// then heartbeats. It reports the host's own open ports (PR2, -posture) and, when
// -sweep is set, connect-scans the OTHER in-scope hosts the server hands out and
// reports what is open (PR3). The server owns the scope on both ends of the sweep.
// Hosts found with a directory port open get an anonymous RootDSE query, which
// identifies Active Directory domain controllers (PR4, -ad).
//
// It depends only on the standard library so the cross-compiled binary stays
// small and its module graph never diverges from the server's.
//
// Usage:
//
//	sudex-agent -server https://sudex.internal:8787 -token sdxe_... -name dc01
//
// After a successful enroll the bearer is written to the state file (0600) so a
// restart resumes without re-enrolling. Delete the state file to force re-enroll.

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"
)

func main() {
	var (
		server    = flag.String("server", "", "sudex base URL, e.g. https://sudex.internal:8787 (required)")
		token     = flag.String("token", "", "enrollment token (sdxe_...), required on first run")
		name      = flag.String("name", "", "agent name shown in the console (default: hostname)")
		statePath = flag.String("state", "sudex-agent-state.json", "path to persist the agent bearer across restarts")
		interval  = flag.Duration("interval", time.Minute, "heartbeat interval")
		insecure  = flag.Bool("insecure", false, "skip TLS certificate verification (self-signed sudex only)")
		once      = flag.Bool("once", false, "enroll (if needed) and send a single heartbeat, then exit")
		posture   = flag.Bool("posture", true, "scan this host's own open TCP ports and report them")
		ports     = flag.String("ports", defaultPorts, "comma-separated TCP ports (and a-b ranges) to scan")
		scanTO    = flag.Duration("scan-timeout", 2*time.Second, "per-port connect timeout")
		scanConc  = flag.Int("scan-concurrency", 64, "number of concurrent port probes")
		sweep     = flag.Bool("sweep", false, "sweep OTHER in-scope hosts the server hands out (off by default)")
		sweepInt  = flag.Duration("sweep-interval", 15*time.Minute, "minimum time between network sweeps (and AD queries)")
		adProbe   = flag.Bool("ad", true, "query the RootDSE of scanned hosts with LDAP open to identify AD domain controllers")
		adSRV     = flag.Bool("ad-srv", true, "also look up the DCs each found AD domain advertises in DNS (reported, not queried)")
		adTO      = flag.Duration("ad-timeout", 5*time.Second, "timeout for one RootDSE query")
	)
	flag.Parse()

	if *server == "" {
		fatal("missing -server")
	}
	base := strings.TrimRight(*server, "/")
	if *name == "" {
		if hn, err := os.Hostname(); err == nil {
			*name = hn
		}
	}

	c := &client{
		base: base,
		http: &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: *insecure}, //nolint:gosec // opt-in for self-signed sudex
			},
		},
		scan: scanConfig{
			enabled:     *posture,
			ports:       parsePorts(*ports),
			timeout:     *scanTO,
			concurrency: *scanConc,
		},
		ad: adConfig{enabled: *adProbe, srv: *adSRV, timeout: *adTO},
	}

	st, _ := loadState(*statePath)
	if st.AgentToken == "" {
		if *token == "" {
			fatal("no saved bearer and no -token: provide the enrollment token for the first run")
		}
		if err := c.enroll(*token, *name, st, *statePath); err != nil {
			fatal("enroll failed: %v", err)
		}
	} else {
		log.Printf("resuming as agent #%d (state %s)", st.AgentID, *statePath)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// First heartbeat right away so the console shows the agent live, then a
	// posture scan of this host's own open ports, then (opt-in) a scope-gated
	// sweep of the other in-scope hosts the server hands out, then an AD query of
	// any scanned host with a directory port open.
	hbErr := c.heartbeat(st)
	if hbErr != nil {
		log.Printf("heartbeat failed: %v", hbErr)
	}
	var postureOpen, sweepOpen []openService
	if c.scan.enabled {
		var err error
		if postureOpen, err = c.reportPosture(st); err != nil {
			log.Printf("posture report failed: %v", err)
		}
	}
	var lastSweep, lastAD time.Time
	if *sweep {
		var err error
		if sweepOpen, err = c.runSweep(st); err != nil {
			log.Printf("sweep failed: %v", err)
		}
		lastSweep = time.Now()
	}
	if c.ad.enabled {
		if err := c.probeAD(st, joinOpen(postureOpen, sweepOpen)); err != nil {
			log.Printf("ad report failed: %v", err)
		}
		lastAD = time.Now()
	}
	if *once {
		// A one-shot run reports the heartbeat outcome in its exit code so it can
		// be used as a liveness check or in a script.
		if hbErr != nil {
			os.Exit(1)
		}
		return
	}

	ticker := time.NewTicker(*interval)
	defer ticker.Stop()
	log.Printf("heartbeating every %s; Ctrl-C to stop", *interval)
	for {
		select {
		case <-ctx.Done():
			log.Printf("shutting down")
			return
		case <-ticker.C:
			if err := c.heartbeat(st); err != nil {
				log.Printf("heartbeat failed: %v", err)
			}
			if c.scan.enabled {
				open, err := c.reportPosture(st)
				if err != nil {
					log.Printf("posture report failed: %v", err)
				}
				postureOpen = open
			}
			if *sweep && time.Since(lastSweep) >= *sweepInt {
				open, err := c.runSweep(st)
				if err != nil {
					log.Printf("sweep failed: %v", err)
				}
				sweepOpen = open
				lastSweep = time.Now()
			}
			if c.ad.enabled && time.Since(lastAD) >= *sweepInt {
				if err := c.probeAD(st, joinOpen(postureOpen, sweepOpen)); err != nil {
					log.Printf("ad report failed: %v", err)
				}
				lastAD = time.Now()
			}
		}
	}
}

// state is the small persisted record so a restart need not re-enroll.
type state struct {
	AgentID    int64  `json:"agent_id"`
	AgentToken string `json:"agent_token"`
	TaskID     int64  `json:"task_id"`
}

func loadState(path string) (*state, error) {
	st := &state{}
	b, err := os.ReadFile(path)
	if err != nil {
		return st, err
	}
	return st, json.Unmarshal(b, st)
}

func saveState(path string, st *state) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

// hostInfo is this host's self-description, sent on enroll and every heartbeat.
type hostInfo struct {
	Hostname string   `json:"hostname"`
	OS       string   `json:"os"`
	IPs      []string `json:"ips"`
}

// gatherHostInfo collects the hostname, OS and this host's non-loopback,
// non-link-local unicast IP addresses.
func gatherHostInfo() hostInfo {
	hi := hostInfo{OS: runtime.GOOS}
	hi.Hostname, _ = os.Hostname()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return hi
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip := ipNet.IP
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			continue
		}
		hi.IPs = append(hi.IPs, ip.String())
	}
	return hi
}

type client struct {
	base string
	http *http.Client
	scan scanConfig
	ad   adConfig
}

// joinOpen returns the open services of the posture scan and the sweep as one list.
func joinOpen(a, b []openService) []openService {
	out := make([]openService, 0, len(a)+len(b))
	return append(append(out, a...), b...)
}

// enroll trades the enrollment token for an agent bearer and persists it.
func (c *client) enroll(token, name string, st *state, statePath string) error {
	body := map[string]any{"token": token, "name": name, "host_info": gatherHostInfo()}
	var resp struct {
		AgentID    int64  `json:"agent_id"`
		AgentToken string `json:"agent_token"`
		TaskID     int64  `json:"task_id"`
		Registered int    `json:"registered"`
	}
	if err := c.post("/api/host-agents/enroll", "", body, &resp); err != nil {
		return err
	}
	st.AgentID, st.AgentToken, st.TaskID = resp.AgentID, resp.AgentToken, resp.TaskID
	if err := saveState(statePath, st); err != nil {
		return fmt.Errorf("saving state: %w", err)
	}
	log.Printf("enrolled as agent #%d on task %d (%d host IPs registered); bearer saved to %s",
		resp.AgentID, resp.TaskID, resp.Registered, statePath)
	return nil
}

// heartbeat reports liveness and refreshed host facts.
func (c *client) heartbeat(st *state) error {
	body := map[string]any{"host_info": gatherHostInfo()}
	var resp struct {
		OK         bool              `json:"ok"`
		Registered int               `json:"registered"`
		Scope      []json.RawMessage `json:"scope"`
	}
	if err := c.post("/api/host-agents/heartbeat", st.AgentToken, body, &resp); err != nil {
		return err
	}
	log.Printf("heartbeat ok (%d host IPs registered, %d scope entries)", resp.Registered, len(resp.Scope))
	return nil
}

// post sends a JSON body and decodes a JSON response. A non-2xx status is an error
// carrying the server's message.
func (c *client) post(path, bearer string, body, out any) error {
	buf, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, c.base+path, bytes.NewReader(buf))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("%s: %s: %s", path, res.Status, strings.TrimSpace(string(data)))
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

// get sends an authenticated GET and decodes a JSON response. A non-2xx status is
// an error carrying the server's message.
func (c *client) get(path, bearer string, out any) error {
	req, err := http.NewRequest(http.MethodGet, c.base+path, nil)
	if err != nil {
		return err
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("%s: %s: %s", path, res.Status, strings.TrimSpace(string(data)))
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

func fatal(format string, args ...any) {
	log.Printf(format, args...)
	os.Exit(1)
}
