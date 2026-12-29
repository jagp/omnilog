//go:build unix

package watch

import (
	"errors"
	"os"
	"syscall"
)

func native(rel string) string { return rel }

func gone(err error) bool { return err == syscall.ENOENT || errors.Is(err, syscall.ENOENT) }

func open(p string, flags int) (int, error) {
	for {
		fd, err := syscall.Open(p, flags, 0)
		if err != syscall.EINTR {
			return fd, err
		}
	}
}

const (
	noFollow = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	careful  = syscall.O_RDONLY | syscall.O_CLOEXEC | noFollow
)

// plain opens a file for a read in parts, under the rules of slurp.
func plain(full string) (*os.File, error) {
	f, err := os.OpenFile(full, careful, 0)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, errChanged
	}
	return f, nil
}

// slurp reads a whole ordinary file. It never waits: what was a file a moment ago may be a
// pipe by now. It never follows a symlink that took the file's place either.
func slurp(full string, size int64) ([]byte, error) {
	fd, err := open(full, careful)
	if err == syscall.ELOOP {
		return nil, errChanged
	}
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil, errChanged
	}
	b := make([]byte, 0, max(size, int64(st.Size))+1)
	for {
		if len(b) > MaxFile {
			return nil, errChanged
		}
		if len(b) == cap(b) {
			b = append(b, 0)[:len(b)]
		}
		n, err := syscall.Read(fd, b[len(b):cap(b)])
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return nil, err
		}
		if n <= 0 {
			return b, nil
		}
		b = b[:len(b)+n]
	}
}
