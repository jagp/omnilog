//go:build unix

package store

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestPipesAndHugeFiles(t *testing.T) {
	s := fresh(t)
	h := Sum([]byte("hello"))
	must(t, os.MkdirAll(filepath.Dir(s.path(h)), 0o700))
	must(t, syscall.Mkfifo(s.path(h), 0o600))
	must(t, syscall.Mkfifo(filepath.Join(s.Dir, "pack-pipe"), 0o600))
	if s.Check(h) == nil { // and returns at all
		t.Error("a pipe was read")
	}
	must(t, os.Remove(s.path(h)))
	must(t, os.WriteFile(s.path(h), nil, 0o600))
	must(t, os.Truncate(s.path(h), 1<<40))
	if s.Check(h) == nil {
		t.Error("a huge file was read")
	}
}
