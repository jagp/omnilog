//go:build !linux && !darwin

package watch

import "os"

func sys(os.FileInfo) (int64, uint64) { return 0, 0 }
