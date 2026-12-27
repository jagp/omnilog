//go:build unix

// Package lock makes parallel hooks take turns.
package lock

import (
	"os"
	"syscall"
	"time"
)

// Take waits up to limit for the lock file. The returned func releases it. A nil func
// means the wait ran out.
func Take(path string, limit time.Duration) func() {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil
	}
	for end := time.Now().Add(limit); ; time.Sleep(time.Millisecond) {
		if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil {
			return func() { f.Close() }
		}
		if time.Now().After(end) {
			f.Close()
			return nil
		}
	}
}
