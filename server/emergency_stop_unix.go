//go:build unix

package server

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// killExecProcesses kills every process of the executor identity and returns how
// many. It acts only when agent processes run under an identity of their own: the
// server's uid and root are never touched. Processes are found through /proc; where
// it is missing nothing is killed here and cancelled runs end their own children.
func killExecProcesses(p ExecPrivilege) int {
	if !p.Enabled || p.UID == 0 || int(p.UID) == os.Getuid() || int(p.UID) == os.Geteuid() {
		return 0
	}
	killed := 0
	// A process may fork between the listing and the signal: look again until a
	// pass finds none.
	for pass := 0; pass < 5; pass++ {
		found := 0
		for _, pid := range processesOf(p.UID) {
			if err := syscall.Kill(pid, syscall.SIGKILL); err == nil {
				found++
			}
		}
		if killed += found; found == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	return killed
}

// processesOf lists the live processes whose /proc entry belongs to uid. Zombies
// are left out: they cannot be killed, and their parent reaps them.
func processesOf(uid uint32) []int {
	dirs, err := filepath.Glob("/proc/[0-9]*")
	if err != nil {
		return nil
	}
	var out []int
	for _, dir := range dirs {
		pid, err := strconv.Atoi(filepath.Base(dir))
		if err != nil || pid <= 1 || pid == os.Getpid() {
			continue
		}
		fi, err := os.Stat(dir)
		if err != nil {
			continue
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid == uid && !zombie(dir) {
			out = append(out, pid)
		}
	}
	return out
}

func zombie(dir string) bool {
	raw, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return true // gone
	}
	// "pid (comm) S …": comm may hold anything, so read after the last bracket.
	for i := len(raw) - 1; i >= 0; i-- {
		if raw[i] == ')' {
			return i+2 < len(raw) && raw[i+2] == 'Z'
		}
	}
	return false
}

// killGroupOnCancel makes a cancelled command take its children with it. Call it
// after applyExecCredential.
func killGroupOnCancel(c *exec.Cmd) {
	if c.SysProcAttr == nil {
		c.SysProcAttr = &syscall.SysProcAttr{}
	}
	c.SysProcAttr.Setpgid = true
	c.Cancel = func() error {
		err := syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
}
