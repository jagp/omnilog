// Package lock makes parallel hooks take turns.
package lock

import (
	"os"
	"syscall"
	"time"
	"unsafe"
)

var lockFileEx = syscall.NewLazyDLL("kernel32.dll").NewProc("LockFileEx")

// Take waits up to limit for the lock file. The returned func releases it. A nil func
// means the wait ran out.
func Take(path string, limit time.Duration) func() {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil
	}
	for end := time.Now().Add(limit); ; time.Sleep(time.Millisecond) {
		var ov syscall.Overlapped
		const exclusiveNow = 2 | 1 // LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY
		if r, _, _ := lockFileEx.Call(f.Fd(), exclusiveNow, 0, 1, 0, uintptr(unsafe.Pointer(&ov))); r != 0 {
			return func() { f.Close() }
		}
		if time.Now().After(end) {
			f.Close()
			return nil
		}
	}
}
