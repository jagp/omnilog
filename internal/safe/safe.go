// Package safe reads and writes small files that somebody else may have prepared: a
// repository can carry a link to /dev/zero, a named pipe or a link into the home folder in
// any place that omnilog looks.
package safe

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
)

// Read returns a regular file of at most limit bytes. Links to regular files are followed.
func Read(path string, limit int64) ([]byte, error) {
	st, err := os.Stat(path) // before opening: opening a pipe would wait for its writer
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > limit {
		return nil, errors.New(path + " is not a file omnilog reads")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit))
}

// Write replaces path in one step. A link that stands there is replaced, not followed.
func Write(path string, b []byte) error {
	var x [6]byte
	rand.Read(x[:])
	tmp := filepath.Join(filepath.Dir(path), ".new-"+hex.EncodeToString(x[:]))
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// Over writes b over a small file in place, with one system call: no new file, no rename,
// which on Windows cost more than everything else a hook does. What was longer is filled
// with spaces. It is only for omnilog's own folder, where nobody else plants links.
func Over(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return Write(path, b)
	}
	st, err := f.Stat()
	if err == nil {
		n := (int64(len(b)) + 511) / 512 * 512
		if st.Size() > n {
			n = st.Size()
		}
		b = append(b[:len(b):len(b)], bytes.Repeat([]byte(" "), int(n)-len(b))...)
		_, err = f.WriteAt(b, 0)
	}
	if e := f.Close(); err == nil {
		err = e
	}
	return err
}

// Own reports an error when path exists and is not of the wanted sort itself: a link in the
// place of omnilog's own folder or log would send the record somewhere else.
func Own(path string, dir bool) error {
	st, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if st.IsDir() != dir || !dir && !st.Mode().IsRegular() {
		return errors.New(path + " was replaced by something else")
	}
	return nil
}
