//go:build !unix

package replay

import (
	"os/exec"
	"strconv"
)

func group(*exec.Cmd) {}

func kill(c *exec.Cmd) {
	if c.Process != nil {
		exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(c.Process.Pid)).Run()
	}
}

func alive(*exec.Cmd) bool { return false }
