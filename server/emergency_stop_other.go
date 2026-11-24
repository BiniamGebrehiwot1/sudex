//go:build !unix

package server

import "os/exec"

func killExecProcesses(ExecPrivilege) int { return 0 }

func killGroupOnCancel(*exec.Cmd) {}
