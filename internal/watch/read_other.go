//go:build !unix

package watch

import (
	"os"
	"path/filepath"
)

const noFollow = 0

func native(rel string) string { return filepath.FromSlash(rel) }

func gone(err error) bool { return os.IsNotExist(err) }

func plain(full string) (*os.File, error) { return os.Open(full) }

func slurp(full string, _ int64) ([]byte, error) {
	b, err := os.ReadFile(full)
	if err == nil && len(b) > MaxFile {
		return nil, errChanged
	}
	return b, err
}
