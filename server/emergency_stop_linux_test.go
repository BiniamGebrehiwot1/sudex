package server

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestKillExecProcessesSparesServerAndRoot(t *testing.T) {
	c := exec.Command("sleep", "30")
	if err := c.Start(); err != nil {
		t.Skip(err)
	}
	defer func() { _ = c.Process.Kill(); _ = c.Wait() }()
	for _, p := range []ExecPrivilege{
		{}, {Enabled: false, UID: 10001}, {Enabled: true, UID: 0}, {Enabled: true, UID: uint32(os.Getuid())},
	} {
		if n := killExecProcesses(p); n != 0 {
			t.Fatalf("%+v killed %d processes", p, n)
		}
	}
	if pids := processesOf(uint32(os.Getuid())); !slices.Contains(pids, c.Process.Pid) || slices.Contains(pids, os.Getpid()) {
		t.Fatalf("processes of this user %v, want the child %d and not the server", pids, c.Process.Pid)
	}
}

func TestKillGroupOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := exec.CommandContext(ctx, "sh", "-c", "sleep 60 & echo $!; wait")
	killGroupOnCancel(c)
	out, err := c.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		t.Skip(err)
	}
	line, _ := bufio.NewReader(out).ReadString('\n')
	child, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	_ = c.Wait()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if zombie("/proc/" + strconv.Itoa(child)) {
			return
		}
		if raw, err := os.ReadFile("/proc/" + strconv.Itoa(child) + "/stat"); err != nil || strings.Contains(string(raw), ") Z") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("child %d survived the cancel", child)
		}
	}
}
