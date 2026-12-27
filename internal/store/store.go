// Package store keeps file contents (secrets already removed) by the sha256 of their bytes.
package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
)

type Store struct{ Dir string }

func (s Store) path(h string) string { return filepath.Join(s.Dir, h[:2], h[2:]) }

func Sum(b []byte) string {
	x := sha256.Sum256(b)
	return hex.EncodeToString(x[:])
}

// Put stores b and returns its name. Contents already there are not written again.
func (s Store) Put(b []byte) (string, error) {
	h := Sum(b)
	p := s.path(h)
	if st, err := os.Lstat(p); err == nil && st.Size() == int64(len(b)) {
		return h, nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(filepath.Dir(p), "tmp-")
	if err != nil {
		return "", err
	}
	_, err = f.Write(b)
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Rename(f.Name(), p)
	}
	if err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return h, nil
}

// Get returns stored contents after checking that they still match their name.
func (s Store) Get(h string) ([]byte, error) {
	if len(h) != 64 {
		return nil, errors.New("not a content name")
	}
	b, err := os.ReadFile(s.path(h))
	if err != nil {
		return nil, errors.New("missing")
	}
	if Sum(b) != h {
		return nil, errors.New("changed after it was stored")
	}
	return b, nil
}

func (s Store) Check(h string) error { _, err := s.Get(h); return err }
