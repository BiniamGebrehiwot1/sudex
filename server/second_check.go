package server

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"slices"
	"time"

	"sudex/db"
)

// The second check has an independent session try to reproduce each serious new
// finding. It spends model tokens and contacts the target again, so it is off until an
// operator turns it on, it runs one session at a time, and it stops at a daily limit.
// Findings reported before it was turned on are never picked up.

const (
	settingSecondCheck = "second_check"

	secondCheckTick = 30 * time.Second
	// secondCheckSettle lets the reporter finish binding evidence first.
	secondCheckSettle       = 3 * time.Minute
	secondCheckDefaultLimit = 10
	secondCheckMaxLimit     = 200
)

// SecondCheckConfig is the stored configuration.
type SecondCheckConfig struct {
	Enabled    bool      `json:"enabled"`
	Severities []string  `json:"severities"`
	DailyLimit int       `json:"daily_limit"`
	Since      time.Time `json:"since"` // when it was last turned on
}

type secondCheckDTO struct {
	SecondCheckConfig
	db.SecondCheckUsage
	Unavailable string `json:"unavailable,omitempty"` // why no check can start now
}

func defaultSecondCheck() SecondCheckConfig {
	return SecondCheckConfig{Severities: []string{db.SeverityCritical, db.SeverityHigh}, DailyLimit: secondCheckDefaultLimit}
}

// secondCheckConfig reads the configuration. One that cannot be read is off: an unread
// limit must not be exceeded.
func (s *Server) secondCheckConfig() (SecondCheckConfig, error) {
	raw, ok, err := s.m.pg.GetSetting(settingSecondCheck)
	if err != nil || !ok {
		return defaultSecondCheck(), err
	}
	var c SecondCheckConfig
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		return defaultSecondCheck(), err
	}
	return c, nil
}

func (s *Server) getSecondCheck(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	c, err := s.secondCheckConfig()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.writeSecondCheck(w, r, c)
}

func (s *Server) writeSecondCheck(w http.ResponseWriter, r *http.Request, c SecondCheckConfig) {
	usage, err := s.m.pg.SecondCheckUsage(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	_, reason := s.retestUnavailable()
	writeJSON(w, 200, secondCheckDTO{SecondCheckConfig: c, SecondCheckUsage: usage, Unavailable: reason})
}

func (s *Server) putSecondCheck(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Enabled    bool     `json:"enabled"`
		Severities []string `json:"severities"`
		DailyLimit int      `json:"daily_limit"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var severities []string
	for _, sev := range req.Severities {
		if !db.ValidSeverity(sev) {
			writeErr(w, 400, "bad severity: "+sev)
			return
		}
		if !slices.Contains(severities, sev) {
			severities = append(severities, sev)
		}
	}
	if len(severities) == 0 {
		writeErr(w, 400, "choose at least one severity")
		return
	}
	if req.DailyLimit < 1 || req.DailyLimit > secondCheckMaxLimit {
		writeErr(w, 400, "daily_limit must be between 1 and 200")
		return
	}
	c, err := s.secondCheckConfig()
	if err != nil {
		log.Printf("[second-check] stored configuration is replaced: %v", err)
	}
	if req.Enabled && !c.Enabled {
		c.Since = time.Now().UTC() // the backlog is never checked
	}
	c.Enabled, c.Severities, c.DailyLimit = req.Enabled, severities, req.DailyLimit
	raw, _ := json.Marshal(c)
	if err := pg.SetSetting(settingSecondCheck, string(raw)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.writeSecondCheck(w, r, c)
}

// runSecondChecks starts second checks until ctx ends.
func (s *Server) runSecondChecks(ctx context.Context) {
	tick := time.NewTicker(secondCheckTick)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if err := s.secondCheckOnce(ctx); err != nil && ctx.Err() == nil {
				log.Printf("[second-check] %v", err)
			}
		}
	}
}

// secondCheckOnce starts at most one second check.
func (s *Server) secondCheckOnce(ctx context.Context) error {
	c, err := s.secondCheckConfig()
	if err != nil || !c.Enabled || len(c.Severities) == 0 {
		return err
	}
	usage, err := s.m.pg.SecondCheckUsage(ctx)
	if err != nil || usage.Running > 0 || usage.Today >= c.DailyLimit {
		return err
	}
	if code, _ := s.retestUnavailable(); code != 0 {
		return nil // shown on the settings card; the finding stays due
	}
	id, err := s.m.pg.NextSecondCheck(ctx, c.Severities, c.Since, secondCheckSettle)
	if err != nil || id == 0 {
		return err
	}
	retest, conv, created, err := s.m.pg.CreateFindingSecondCheck(ctx, id)
	if err != nil || !created {
		return err
	}
	log.Printf("[second-check] finding #%d (%d of %d today)", id, usage.Today+1, c.DailyLimit)
	s.runRetest(retest, conv)
	return nil
}
