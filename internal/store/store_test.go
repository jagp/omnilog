package store

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func fresh(t *testing.T) Store { return Store{filepath.Join(t.TempDir(), "objects")} }

func content(i int) []byte { return []byte(strings.Repeat(fmt.Sprintf("content %d\n", i), i%50)) }

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func pack1(t *testing.T, s Store, n int) (names []string, file string) {
	b := s.Batch()
	for i := 0; i < n; i++ {
		h, err := b.Put(content(i))
		must(t, err)
		names = append(names, h)
	}
	must(t, b.Close())
	packs, _ := filepath.Glob(filepath.Join(s.Dir, "pack-*"))
	if len(packs) != 1 {
		t.Fatalf("%d packs", len(packs))
	}
	return names, packs[0]
}

func forget(s Store) { listedMu.Lock(); delete(listed, s.Dir); listedMu.Unlock() }

func TestPutGetSingle(t *testing.T) {
	s := fresh(t)
	for i := 0; i < 60; i++ {
		h, err := s.Put(content(i))
		must(t, err)
		b, err := s.Get(h)
		must(t, err)
		if !bytes.Equal(b, content(i)) {
			t.Fatal("different contents")
		}
	}
}

func TestBatchSizes(t *testing.T) {
	big := bytes.Repeat([]byte("x"), largest+5)
	for _, n := range []int{0, 1, fewest - 1, fewest, fewest + 1, 500} {
		s := fresh(t)
		b := s.Batch()
		var names []string
		for i := 0; i < n; i++ {
			h, err := b.Put(content(i))
			must(t, err)
			names = append(names, h)
		}
		hb, err := b.Put(big)
		must(t, err)
		must(t, b.Close())
		for i, h := range names {
			got, err := s.Get(h)
			must(t, err)
			if !bytes.Equal(got, content(i)) {
				t.Fatal("different contents")
			}
		}
		must(t, s.Check(hb))
	}
}

// Several processes at once: Puts and batches of the same contents while others read.
func TestConcurrent(t *testing.T) {
	s := fresh(t)
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b := s.Batch()
			for i := 0; i < 200; i++ {
				put := s.Put
				if w%2 == 0 {
					put = b.Put
				}
				h, err := put(content(i))
				if err != nil {
					t.Error(err)
				} else if w%2 == 1 {
					if err := s.Check(h); err != nil {
						t.Error(i, err)
					}
				}
			}
			if err := b.Close(); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	for i := 0; i < 200; i++ {
		must(t, s.Check(Sum(content(i))))
	}
	if left, _ := filepath.Glob(filepath.Join(s.Dir, "*", "tmp-*")); left != nil {
		t.Error("left behind:", left)
	}
}

func TestOneBatchManyGoroutines(t *testing.T) {
	s := fresh(t)
	b := s.Batch()
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 1000; i++ {
				b.Put(content(i))
			}
		}()
	}
	wg.Wait()
	must(t, b.Close())
	for i := 0; i < 1000; i++ {
		must(t, s.Check(Sum(content(i))))
	}
}

func TestSecondBatchKeepsOnlyWhatIsNew(t *testing.T) {
	s := fresh(t)
	pack1(t, s, 300)
	b := s.Batch()
	for i := 0; i < 301; i++ {
		b.Put([]byte(fmt.Sprint("other ", i)))
		b.Put(content(i % 300))
	}
	must(t, b.Close())
	st, n := int64(0), 0
	packs, _ := filepath.Glob(filepath.Join(s.Dir, "pack-*"))
	for _, p := range packs {
		fi, _ := os.Stat(p)
		st, n = st+fi.Size(), n+1
	}
	if n != 2 || st > 200_000 {
		t.Fatal(n, "packs of", st, "bytes")
	}
}

// Every damaged byte of a pack either changes nothing or is reported.
func TestCorruptPack(t *testing.T) {
	s := fresh(t)
	names, file := pack1(t, s, 40)
	good, err := os.ReadFile(file)
	must(t, err)
	for at := 0; at < len(good); at += 7 {
		bad := bytes.Clone(good)
		bad[at] ^= 0x55
		must(t, os.WriteFile(file, bad, 0o600))
		forget(s)
		failed := 0
		for i, h := range names {
			b, err := s.Get(h)
			if err != nil {
				failed++
			} else if !bytes.Equal(b, content(i)) {
				t.Fatalf("byte %d: wrong contents", at)
			}
		}
		if failed == 0 && at >= len(packMagic) {
			t.Fatalf("byte %d of %d: not noticed", at, len(good))
		}
	}
	for _, n := range []int{0, 10, len(good) / 2, len(good) - 1} {
		must(t, os.WriteFile(file, good[:n], 0o600))
		forget(s)
		if s.Check(names[5]) == nil {
			t.Fatal("cut off at", n, "and not noticed")
		}
	}
	// Changed after this process read the list.
	must(t, os.WriteFile(file, good, 0o600))
	forget(s)
	must(t, s.Check(names[7]))
	must(t, os.WriteFile(file, bytes.Replace(good, []byte("content 7"), []byte("content 8"), 1), 0o600))
	if s.Check(names[7]) == nil {
		t.Fatal("a later change was not noticed")
	}
}

func TestCorruptSingle(t *testing.T) {
	s := fresh(t)
	h, err := s.Put([]byte("hello"))
	must(t, err)
	for _, bad := range []string{"hellO", "hell", "hello\n", ""} {
		must(t, os.WriteFile(s.path(h), []byte(bad), 0o600))
		if err := s.Check(h); err != errChanged {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	// Cut off by a crash: the next Put mends it.
	_, err = s.Put([]byte("hello"))
	must(t, err)
	must(t, s.Check(h))
	if err := s.Check(Sum([]byte("never"))); err != errMissing {
		t.Fatal(err)
	}
}

func TestCrashLeftovers(t *testing.T) {
	s := fresh(t)
	must(t, os.MkdirAll(filepath.Join(s.Dir, "ab"), 0o700))
	old, young := filepath.Join(s.Dir, "tmp-1"), filepath.Join(s.Dir, "tmp-2")
	for _, p := range []string{old, young, filepath.Join(s.Dir, "ab", "tmp-3"), filepath.Join(s.Dir, "pack-half")} {
		must(t, os.WriteFile(p, []byte(packMagic+"half"), 0o600))
	}
	past := time.Now().Add(-48 * time.Hour)
	must(t, os.Chtimes(old, past, past))
	b := s.Batch()
	for i := 0; i < 100; i++ {
		b.Put(content(i))
	}
	must(t, b.Close())
	for i := 0; i < 100; i++ {
		must(t, s.Check(Sum(content(i))))
	}
	if _, err := os.Stat(old); err == nil {
		t.Error("an old leftover stayed")
	}
	if _, err := os.Stat(young); err != nil {
		t.Error("a leftover that may still be in use was removed")
	}
	// A batch that never closed leaves nothing that counts.
	b = s.Batch()
	for i := 0; i < 100; i++ {
		b.Put([]byte(fmt.Sprint("lost ", i)))
	}
	b.f.Close()
	if err := s.Check(Sum([]byte("lost 3"))); err != errMissing {
		t.Error(err)
	}
}

func TestNames(t *testing.T) {
	s := fresh(t)
	h, err := s.Put([]byte("hello"))
	must(t, err)
	zero := "/dev/zero"
	for _, bad := range []string{"", h[:63], h + "0", strings.ToUpper(h), "../" + h[3:], h[:63] + "g", h[:63] + "\x00",
		strings.Repeat("../", 20)[:64-len(zero)] + zero} {
		if s.Check(bad) != errName {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a privilege there")
	}
	s := fresh(t)
	b := []byte("hello")
	h := Sum(b)
	out := t.TempDir()
	victim := filepath.Join(out, "victim")
	must(t, os.WriteFile(victim, b, 0o600))

	// In the object's place, with the right contents behind it.
	must(t, os.MkdirAll(filepath.Dir(s.path(h)), 0o700))
	must(t, os.Symlink(victim, s.path(h)))
	if s.Check(h) == nil {
		t.Error("an object was read through a symlink")
	}
	must(t, os.WriteFile(victim, []byte("mine!"), 0o600))
	_, err := s.Put(b)
	must(t, err)
	must(t, s.Check(h))
	if got, _ := os.ReadFile(victim); string(got) != "mine!" {
		t.Error("written through a symlink")
	}

	// In the folder's place.
	must(t, os.RemoveAll(filepath.Dir(s.path(h))))
	away := filepath.Join(out, "away")
	must(t, os.Mkdir(away, 0o700))
	must(t, os.Symlink(away, filepath.Dir(s.path(h))))
	_, err = s.Put(b)
	must(t, err)
	must(t, s.Check(h))
	if kids, _ := os.ReadDir(away); len(kids) != 0 {
		t.Error("written through a symlinked folder")
	}

	// A pack.
	names, file := pack1(t, s, 40)
	must(t, os.Rename(file, victim))
	must(t, os.Symlink(victim, file))
	forget(s)
	if s.Check(names[5]) == nil {
		t.Error("a pack was read through a symlink")
	}
}
