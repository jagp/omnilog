package watch

import (
	"os"
	"syscall"
)

func sys(fi os.FileInfo) (int64, uint64) {
	if s, ok := fi.Sys().(*syscall.Stat_t); ok {
		return s.Ctimespec.Nano(), s.Ino
	}
	return 0, 0
}
