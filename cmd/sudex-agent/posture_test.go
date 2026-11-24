package main

import (
	"net"
	"reflect"
	"testing"
	"time"
)

func TestParsePorts(t *testing.T) {
	got := parsePorts("22, 80 ,443,8000-8002,22,bad,70000,0,100-99,-5")
	want := []int{22, 80, 443, 8000, 8001, 8002}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parsePorts = %v, want %v", got, want)
	}
	if len(parsePorts("")) != 0 {
		t.Errorf("parsePorts(\"\") should be empty, got %v", parsePorts(""))
	}
	if len(parsePorts("nonsense,0,99999")) != 0 {
		t.Errorf("all-invalid input should be empty")
	}
}

// TestScanHostFindsListener starts a real listener and confirms the connect scan
// reports its port as open.
func TestScanHostFindsListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	sc := scanConfig{ports: []int{port}, timeout: time.Second, concurrency: 4}
	open := sc.scanHost([]string{"127.0.0.1"})

	found := false
	for _, o := range open {
		if o.IP == "127.0.0.1" && o.Port == port {
			found = true
		}
	}
	if !found {
		t.Fatalf("scanHost did not report the listening port %d: %v", port, open)
	}
}

// TestScanHostEmpty confirms no targets means no work and no panic.
func TestScanHostEmpty(t *testing.T) {
	sc := scanConfig{ports: nil, timeout: time.Second, concurrency: 4}
	if open := sc.scanHost([]string{"127.0.0.1"}); len(open) != 0 {
		t.Fatalf("expected no open ports with empty port list, got %v", open)
	}
	sc = scanConfig{ports: []int{80}, timeout: time.Second, concurrency: 4}
	if open := sc.scanHost(nil); len(open) != 0 {
		t.Fatalf("expected no open ports with no addresses, got %v", open)
	}
}
