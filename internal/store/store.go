// Package store keeps file contents (secrets already removed) by the sha256 of their bytes.
//
// One content is one file, <first 2 hex digits>/<the other 62>. Many contents that arrive
// together (the first look at a project) share one pack file, see pack.go. Every read
// checks the bytes against their name, wherever they came from.
//
// The folder is within reach of the agent that is being recorded, so nothing in it is
// trusted to be what this package made: names are checked, symlinks are neither followed
// nor written through, and only ordinary files of a sane size are read.
package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// MaxObject is the largest content that is stored or read.
const MaxObject = 256 << 20

type Store struct{ Dir string }

var (
	errMissing = errors.New("missing")
	errChanged = errors.New("changed after it was stored")
	errName    = errors.New("not a content name")
	errLarge   = errors.New("too large to store")
)

func (s Store) path(h string) string { return filepath.Join(s.Dir, h[:2], h[2:]) }

func Sum(b []byte) string {
	x := sha256.Sum256(b)
	return hex.EncodeToString(x[:])
}

// valid reports whether h is exactly 64 lowercase hex digits.
func valid(h string) bool {
	for i := 0; i < len(h); i++ {
		if c := h[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return len(h) == 64
}

// Put stores b and returns its name. Contents already there are not written again.
func (s Store) Put(b []byte) (string, error) {
	h := Sum(b)
	return h, s.put(h, b)
}

func (s Store) put(h string, b []byte) error {
	if len(b) > MaxObject {
		return errLarge
	}
	p := s.path(h)
	dir := filepath.Dir(p)
	if err := realDir(dir); err != nil {
		return err
	}
	there := func() bool {
		st, err := os.Lstat(p)
		return err == nil && st.Mode().IsRegular() && st.Size() == int64(len(b))
	}
	if there() {
		return nil
	}
	// CreateTemp never opens what is already there, and a rename replaces a symlink.
	f, err := os.CreateTemp(dir, "tmp-")
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil {
		// Windows refuses this while another process reads or writes the same content.
		if err = os.Rename(f.Name(), p); err != nil && there() {
			os.Remove(f.Name())
			return nil
		}
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

// realDir makes dir, in place of a symlink or anything else that has its name.
func realDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err == nil && fi.IsDir() {
		return nil
	}
	if err == nil {
		os.Remove(dir)
	}
	if err = os.MkdirAll(filepath.Dir(dir), 0o700); err == nil {
		if err = os.Mkdir(dir, 0o700); errors.Is(err, fs.ErrExist) {
			err = nil // another process was faster
		}
	}
	return err
}

// Get returns stored contents after checking that they still match their name.
func (s Store) Get(h string) ([]byte, error) {
	if !valid(h) {
		return nil, errName
	}
	b, err := s.single(h)
	if err == nil {
		return b, nil
	}
	if b, e := s.unpack(h); e == nil || err == errMissing {
		return b, e
	}
	return nil, err
}

func (s Store) single(h string) ([]byte, error) {
	p := s.path(h)
	if fi, err := os.Lstat(filepath.Dir(p)); err != nil {
		return nil, errMissing
	} else if !fi.IsDir() {
		return nil, errChanged
	}
	f, size, err := openPlain(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errMissing
	}
	if err != nil {
		return nil, errChanged
	}
	defer f.Close()
	if size > MaxObject {
		return nil, errChanged
	}
	b := make([]byte, size)
	if _, err := io.ReadFull(f, b); err != nil || Sum(b) != h {
		return nil, errChanged
	}
	// More bytes than the size said would be a file that is being written to.
	if n, _ := f.Read(make([]byte, 1)); n != 0 {
		return nil, errChanged
	}
	return b, nil
}

func (s Store) Check(h string) error { _, err := s.Get(h); return err }

var errPlain = errors.New("not an ordinary file")

// openPlain opens an ordinary file, and nothing else: no symlink, pipe or device.
func openPlain(p string) (*os.File, int64, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, 0, err
	}
	if !fi.Mode().IsRegular() {
		return nil, 0, errPlain
	}
	f, err := os.OpenFile(p, os.O_RDONLY|plainFlags, 0)
	if err != nil {
		return nil, 0, err
	}
	if fi, err = f.Stat(); err == nil && !fi.Mode().IsRegular() {
		err = errPlain
	}
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	return f, fi.Size(), nil
}
