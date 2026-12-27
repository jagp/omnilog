//go:build !linux

package watch

import "os"

func stat(_ *os.File, k os.DirEntry, p string) (Entry, bool) { return statInfo(k, p) }
