package anchor

import (
	"os/exec"
	"syscall"
)

func detach(c *exec.Cmd) {
	const detachedProcess, newGroup = 0x8, 0x200
	c.SysProcAttr = &syscall.SysProcAttr{CreationFlags: detachedProcess | newGroup, HideWindow: true}
}
