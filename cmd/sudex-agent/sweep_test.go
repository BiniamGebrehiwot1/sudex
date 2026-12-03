package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// sweptReport is the shape the test server decodes from a sweep POST.
type sweptReport struct {
	Listening []struct {
		IP   string `json:"ip"`
		Port int    `json:"port"`
	} `json:"listening"`
}

// TestRunSweepReportsOpenPorts drives runSweep against a fake server that hands
// back one target (a real listener) and confirms the open port is reported.
func TestRunSweepReportsOpenPorts(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	var got sweptReport
	mux := http.NewServeMux()
	mux.HandleFunc("/api/host-agents/targets", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"targets": []string{"127.0.0.1"}, "total": 1})
	})
	mux.HandleFunc("/api/host-agents/sweep", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "ingested": 1})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := &client{base: srv.URL, http: srv.Client(),
		scan: scanConfig{ports: []int{port}, timeout: time.Second, concurrency: 4}}
	if _, err := c.runSweep(&state{AgentToken: "sdxa_x"}); err != nil {
		t.Fatalf("runSweep: %v", err)
	}

	found := false
	for _, l := range got.Listening {
		if l.IP == "127.0.0.1" && l.Port == port {
			found = true
		}
	}
	if !found {
		t.Fatalf("sweep report did not include the open port %d: %+v", port, got.Listening)
	}
}

// TestRunSweepNoTargets confirms an empty target list is a no-op: no sweep is
// posted when the task declares no in-scope hosts.
func TestRunSweepNoTargets(t *testing.T) {
	posted := false
	mux := http.NewServeMux()
	mux.HandleFunc("/api/host-agents/targets", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"targets": []string{}, "total": 0})
	})
	mux.HandleFunc("/api/host-agents/sweep", func(w http.ResponseWriter, r *http.Request) {
		posted = true
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := &client{base: srv.URL, http: srv.Client(),
		scan: scanConfig{ports: []int{80}, timeout: time.Second, concurrency: 2}}
	if _, err := c.runSweep(&state{AgentToken: "x"}); err != nil {
		t.Fatalf("runSweep: %v", err)
	}
	if posted {
		t.Fatal("runSweep posted a sweep with no targets")
	}
}
