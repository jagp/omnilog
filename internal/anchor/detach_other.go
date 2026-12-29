//go:build !unix && !windows

package anchor

import "os/exec"

func detach(*exec.Cmd) {}
