//go:build !linux && !darwin && !windows

package watch

import "os"

type osScan struct{}

func sys(os.FileInfo) (int64, uint64) { return 0, 0 }

func (s *scan) list(full string, _ bool) error { return s.fill(full) }
