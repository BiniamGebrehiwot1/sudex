package main

import "log"

// Scope-gated network sweep (PR3): with -sweep on, the collector asks sudex which
// in-scope hosts to probe, connect-scans them with the same scanner as the host
// posture sweep, and reports the open services back. The server owns the scope on
// both ends — it decides which hosts to hand out and which reported hosts to
// record — so the agent only scans what it is told and only finds what is there.

// targetsResp is what GET /api/host-agents/targets returns.
type targetsResp struct {
	Targets      []string `json:"targets"`
	Total        int      `json:"total"`
	Truncated    bool     `json:"truncated"`
	SkippedLarge []string `json:"skipped_large"`
}

// runSweep fetches the in-scope targets, scans them, and reports the open
// services. No targets (an empty or undeclared allow scope) is a no-op, not an
// error: the sweep simply has nothing authorised to touch. It returns the open
// services even when the report fails, so the AD query can use them.
func (c *client) runSweep(st *state) ([]openService, error) {
	var tr targetsResp
	if err := c.get("/api/host-agents/targets", st.AgentToken, &tr); err != nil {
		return nil, err
	}
	if len(tr.Targets) == 0 {
		log.Printf("sweep: no in-scope targets (declare an ip/cidr allow scope on the task to enable the sweep)")
		return nil, nil
	}
	open := c.scan.scanHost(tr.Targets)
	body := map[string]any{"listening": open}
	var resp struct {
		OK       bool `json:"ok"`
		Ingested int  `json:"ingested"`
		Skipped  int  `json:"skipped"`
		Rejected int  `json:"rejected"`
	}
	if err := c.post("/api/host-agents/sweep", st.AgentToken, body, &resp); err != nil {
		return open, err
	}
	note := ""
	if tr.Truncated {
		note = " (target list truncated at the server cap)"
	}
	log.Printf("sweep: %d targets x %d ports scanned, %d open, %d ingested, %d out-of-scope rejected%s",
		len(tr.Targets), len(c.scan.ports), len(open), resp.Ingested, resp.Rejected, note)
	return open, nil
}
