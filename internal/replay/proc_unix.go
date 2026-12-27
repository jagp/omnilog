//go:build unix

package replay

import (
	"os/exec"
	"syscall"
)

func group(c *exec.Cmd) { c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} }

func kill(c *exec.Cmd) {
	if c.Process != nil {
		syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
	}
}

// alive says that a process of the command's group still exists.
func alive(c *exec.Cmd) bool {
	return c.Process != nil && syscall.Kill(-c.Process.Pid, 0) == nil
}
