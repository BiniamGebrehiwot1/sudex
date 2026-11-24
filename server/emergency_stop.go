package server

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"sudex/agent"
)

// The emergency stop ends all agent work at once and keeps it ended until an
// operator releases it: every task is paused, every chat turn is cancelled, queued
// trigger runs are dropped, agent processes are killed, and no tool call, task, chat
// turn or trigger starts while it is on. The flag is stored, so a restart does not
// lift it. Releasing it starts nothing: tasks stay paused until resumed one by one.

const settingEmergencyStop = "emergency_stop"

// maxStopReason bounds the operator's note.
const maxStopReason = 500

// stopSweepDelay is when processes that were starting during the stop are looked
// for a second time.
const stopSweepDelay = 2 * time.Second

const emergencyStopMessage = "The emergency stop is active: nothing runs until an operator releases it"

// EmergencyStopState is the stored state and what the API returns.
type EmergencyStopState struct {
	Active          bool     `json:"active"`
	Reason          string   `json:"reason,omitempty"`
	By              string   `json:"by,omitempty"`
	At              string   `json:"at,omitempty"`
	TasksPaused     int      `json:"tasks_paused"`
	ChatsStopped    int      `json:"chats_stopped"`
	TriggersDropped int      `json:"triggers_dropped"`
	ProcessesKilled int      `json:"processes_killed"`
	Problems        []string `json:"problems,omitempty"` // what the stop could not do; the block on new work holds anyway
}

type emergencyStop struct {
	active atomic.Bool
	mu     sync.Mutex // serialises engage and release
	state  EmergencyStopState
}

// halted reports whether the emergency stop is on.
func (s *Server) halted() bool { return s.stop.active.Load() }

// refuseWhenHalted answers a request that would start work while the stop is on.
func (s *Server) refuseWhenHalted(w http.ResponseWriter) bool {
	if !s.halted() {
		return false
	}
	writeErr(w, http.StatusLocked, emergencyStopMessage)
	return true
}

// setHalted flips the flag everywhere it is read: the server's own start paths and
// the hook in front of every agent tool call.
func (s *Server) setHalted(on bool) {
	s.stop.active.Store(on)
	if s.m.interceptor != nil {
		s.m.interceptor.SetHalted(on)
	}
}

// loadEmergencyStop restores the flag at startup, before any runtime is restored. A
// state that cannot be read counts as stopped: the alternative is to restart work an
// operator has ordered to end.
func (s *Server) loadEmergencyStop() {
	if s.m.pg == nil {
		return
	}
	raw, ok, err := s.m.pg.GetSetting(settingEmergencyStop)
	if err == nil && !ok {
		return
	}
	s.stop.mu.Lock()
	defer s.stop.mu.Unlock()
	if err == nil {
		err = json.Unmarshal([]byte(raw), &s.stop.state)
	}
	if err != nil {
		s.stop.state = EmergencyStopState{Active: true, Reason: "the stored stop state could not be read", Problems: []string{err.Error()}}
	}
	if s.stop.state.Active {
		s.setHalted(true)
		log.Printf("[stop] emergency stop is still active from before the restart")
	}
}

// engageStop stops everything. It may be repeated while active: it then sweeps again.
func (s *Server) engageStop(by, reason string) EmergencyStopState {
	// First, so that nothing new starts while the rest is being stopped.
	s.setHalted(true)
	s.stop.mu.Lock()
	defer s.stop.mu.Unlock()
	st := EmergencyStopState{Active: true, Reason: reason, By: by, At: time.Now().UTC().Format(time.RFC3339)}
	problem := func(format string, args ...any) {
		msg := fmt.Sprintf(format, args...)
		log.Printf("[stop] %s", msg)
		st.Problems = append(st.Problems, msg)
	}
	// Stored before the sweep: a crash half way must not lift the stop.
	if err := s.storeStop(st); err != nil {
		problem("the stop could not be stored and would not survive a restart: %v", err)
	}

	// Chats first: cancelling them takes no database and no scheduler lock.
	s.chatMu.Lock()
	for _, cancel := range s.chatCancel {
		cancel(agent.AbortEmergencyStop)
		st.ChatsStopped++
	}
	s.chatMu.Unlock()
	s.queueMu.Lock()
	for key, queue := range s.triggerQ {
		st.TriggersDropped += len(queue)
		delete(s.triggerQ, key)
	}
	s.queueMu.Unlock()
	// Every execution context next, so running work ends even if a later step is slow.
	var live []*Task
	for _, t := range s.m.List() {
		lifecycle := t.lifecycleSnapshot()
		if isTerminalStatus(lifecycle.Status) {
			continue
		}
		s.engine.Pause(t.ID, agent.AbortEmergencyStop)
		if !lifecycle.Paused {
			live = append(live, t)
		}
	}
	st.ProcessesKilled = killExecProcesses(s.execPriv)
	for _, t := range live {
		if _, err := s.applyTaskControlWithCause(t, "pause", agent.AbortEmergencyStop); err != nil {
			if lifecycle := t.lifecycleSnapshot(); lifecycle.Paused || isTerminalStatus(lifecycle.Status) {
				continue
			}
			s.engine.Pause(t.ID, agent.AbortEmergencyStop) // whatever the failed control left behind
			problem("task #%s was stopped but its paused state could not be stored: %v", t.ID, err)
			continue
		}
		st.TasksPaused++
	}
	s.stop.state = st
	if err := s.storeStop(st); err != nil && len(st.Problems) == 0 {
		problem("the stop report could not be stored: %v", err)
		s.stop.state = st
	}
	if s.execPriv.Enabled {
		time.AfterFunc(stopSweepDelay, func() {
			if s.halted() {
				killExecProcesses(s.execPriv)
			}
		})
	}
	log.Printf("[stop] EMERGENCY STOP by %q: %d task(s) paused, %d chat turn(s) stopped, %d queued run(s) dropped, %d process(es) killed",
		by, st.TasksPaused, st.ChatsStopped, st.TriggersDropped, st.ProcessesKilled)
	return st
}

// releaseStop lifts the stop. A release that cannot be stored is refused: the next
// restart would bring the stop back without anybody having ordered it.
func (s *Server) releaseStop(by string) (EmergencyStopState, error) {
	s.stop.mu.Lock()
	defer s.stop.mu.Unlock()
	// A task whose pause could not be stored is paused now, or it would run again
	// the moment the stop is lifted.
	for _, t := range s.m.List() {
		lifecycle := t.lifecycleSnapshot()
		if isTerminalStatus(lifecycle.Status) || lifecycle.Paused || !s.halted() {
			continue
		}
		if _, err := s.applyTaskControlWithCause(t, "pause", agent.AbortEmergencyStop); err != nil && !t.lifecycleSnapshot().Paused {
			s.engine.Pause(t.ID, agent.AbortEmergencyStop)
			return s.stop.state, fmt.Errorf("task #%s could not be paused: %w", t.ID, err)
		}
	}
	st := EmergencyStopState{By: by, At: time.Now().UTC().Format(time.RFC3339)}
	if err := s.storeStop(st); err != nil {
		return s.stop.state, err
	}
	s.stop.state = st
	s.setHalted(false)
	log.Printf("[stop] emergency stop released by %q", by)
	return st, nil
}

func (s *Server) storeStop(st EmergencyStopState) error {
	if s.m.pg == nil {
		return nil
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return s.m.pg.SetSetting(settingEmergencyStop, string(raw))
}

// holdRestoredTask keeps a task from running again when the server starts stopped.
func (s *Server) holdRestoredTask(t *Task) {
	lifecycle := t.lifecycleSnapshot()
	if !s.halted() || lifecycle.Paused || isTerminalStatus(lifecycle.Status) {
		return
	}
	s.engine.Pause(t.ID, agent.AbortEmergencyStop)
	if err := s.m.ApplyTaskPause(t.ID); err != nil {
		log.Printf("[stop] task %s: %v", t.ID, err)
	}
}

func (s *Server) getEmergencyStop(w http.ResponseWriter, _ *http.Request) {
	s.stop.mu.Lock()
	st := s.stop.state
	s.stop.mu.Unlock()
	st.Active = s.halted() // a stop that is being carried out already counts
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) postEmergencyStop(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Reason string `json:"reason"`
	}
	// A malformed or missing body never keeps the stop from happening.
	_ = json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req)
	reason := []rune(strings.TrimSpace(req.Reason))
	if len(reason) > maxStopReason {
		reason = reason[:maxStopReason]
	}
	writeJSON(w, http.StatusOK, s.engageStop(s.approver(r), string(reason)))
}

func (s *Server) releaseEmergencyStop(w http.ResponseWriter, r *http.Request) {
	st, err := s.releaseStop(s.approver(r))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "the emergency stop stays active: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}
