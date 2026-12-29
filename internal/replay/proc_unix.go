//go:build unix

package replay

import (
	"bytes"
	"os"
	"os/exec"
	"strconv"
	"syscall"
)

// Claude Code's shell gives each command left running a process group of its own, but all
// of them stay in one session.
func group(c *exec.Cmd) { c.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }

func kill(c *exec.Cmd) {
	if c.Process == nil {
		return
	}
	for _, pid := range members(c.Process.Pid) {
		syscall.Kill(pid, syscall.SIGKILL)
	}
	syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
}

// alive says that a process which the command started still runs.
func alive(c *exec.Cmd) bool {
	if c.Process == nil {
		return false
	}
	if _, err := os.Stat("/proc/self/stat"); err != nil {
		return syscall.Kill(-c.Process.Pid, 0) == nil
	}
	return len(members(c.Process.Pid)) > 0
}

// members lists the running processes of a session, where /proc shows them.
func members(session int) (out []int) {
	d, err := os.Open("/proc")
	if err != nil {
		return nil
	}
	defer d.Close()
	names, _ := d.Readdirnames(-1)
	for _, n := range names {
		pid, err := strconv.Atoi(n)
		if err != nil {
			continue
		}
		b, _ := os.ReadFile("/proc/" + n + "/stat") // pid (name) state parent group session
		f := bytes.Fields(b[bytes.LastIndexByte(b, ')')+1:])
		if len(f) > 3 && string(f[3]) == strconv.Itoa(session) && f[0][0] != 'Z' && f[0][0] != 'X' {
			out = append(out, pid)
		}
	}
	return
}
