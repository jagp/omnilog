package watch

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jagp/omnilog/internal/ledger"
)

var (
	seed   = flag.Int64("seed", 0, "seed of the random test; 0 takes a new one")
	rounds = flag.Int("rounds", 150, "rounds of the random test")
)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func hashOf(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func hashKeep(_ string, b []byte) (string, error) { return hashOf(b), nil }

func write(t testing.TB, p, text string) {
	t.Helper()
	must(t, os.MkdirAll(filepath.Dir(p), 0o755))
	must(t, os.WriteFile(p, []byte(text), 0o644))
}

type simple struct{ mode, hash string }

// naive reads every file of the project, with nothing in common with the code under test
// but the rules on which folders count.
func naive(t testing.TB, root, skip string) map[string]simple {
	out := map[string]simple{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel == "." {
				return nil
			}
			if skipNames[d.Name()] || rel == skip {
				return fs.SkipDir
			}
			for _, m := range []string{"CACHEDIR.TAG", "pyvenv.cfg"} {
				if _, err := os.Lstat(filepath.Join(p, m)); err == nil {
					return fs.SkipDir
				}
			}
			return nil
		}
		if rel == ".git" { // a worktree has a file there
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			to, err := os.Readlink(p)
			out[rel] = simple{"120000", hashOf([]byte(filepath.ToSlash(to)))}
			return err
		}
		if !fi.Mode().IsRegular() {
			return nil
		}
		mode := "100644"
		if fi.Mode()&0o100 != 0 && runtime.GOOS != "windows" {
			mode = "100755"
		}
		b, err := os.ReadFile(p)
		out[rel] = simple{mode, hashOf(b)}
		return err
	})
	must(t, err)
	return out
}

func diff(was, is map[string]simple) []string {
	var out []string
	for p, a := range was {
		if b, ok := is[p]; !ok {
			out = append(out, fmt.Sprintf("%s %.8s -> gone", p, a.hash))
		} else if a != b {
			out = append(out, fmt.Sprintf("%s %.8s -> %.8s %s", p, a.hash, b.hash, b.mode))
		}
	}
	for p, b := range is {
		if _, ok := was[p]; !ok {
			out = append(out, fmt.Sprintf("%s  -> %.8s %s", p, b.hash, b.mode))
		}
	}
	slices.Sort(out)
	return out
}

func told(fs []ledger.File) []string {
	var out []string
	for _, f := range fs {
		if f.After == "" {
			out = append(out, fmt.Sprintf("%s %.8s -> gone", f.Path, f.Before))
		} else {
			out = append(out, fmt.Sprintf("%s %.8s -> %.8s %s", f.Path, f.Before, f.After, f.Mode))
		}
	}
	slices.Sort(out)
	return out
}

func simpleTree(x Tree) map[string]simple {
	out := map[string]simple{}
	for p, e := range x {
		out[p] = simple{e.Mode, e.Hash}
	}
	return out
}

// tinker makes one random change below root.
func tinker(t testing.TB, r *rand.Rand, root string) string {
	var files, dirs []string
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && p != root {
			if d.IsDir() {
				dirs = append(dirs, p)
			} else {
				files = append(files, p)
			}
		}
		return nil
	})
	names := []string{"a", "b", "c", "a b", "x\ty", "new\nline", `q"uote`, ">", "ünï", "a.go", "A2", "node_modules", "CACHEDIR.TAG", ".git", "-", "日本"}
	if runtime.GOOS == "windows" {
		names = []string{"a", "b", "c", "a b", "ünï", "a.go", "node_modules", "CACHEDIR.TAG", ".git", "-", "日本"}
	}
	dir := func() string {
		if len(dirs) == 0 || r.Intn(4) == 0 {
			return root
		}
		return dirs[r.Intn(len(dirs))]
	}
	// Never a symlink: writing through one could leave the test's folder.
	place := func() string {
		for {
			p := filepath.Join(dir(), names[r.Intn(len(names))])
			if fi, err := os.Lstat(p); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
				return p
			}
			os.Remove(p)
		}
	}
	if len(files) == 0 || len(files) < 30 && r.Intn(2) == 0 {
		p := place()
		if r.Intn(2) == 0 {
			p = filepath.Join(p, names[r.Intn(len(names))])
		}
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(fmt.Sprint(r.Intn(1000))), 0o644)
		return "create " + p
	}
	f := files[r.Intn(len(files))]
	plain := func() bool { fi, err := os.Lstat(f); return err == nil && fi.Mode().IsRegular() }
	switch n := r.Intn(14); n {
	case 0, 1: // same size, at once: only the clock could tell
		if plain() {
			b, _ := os.ReadFile(f)
			for i := range b {
				b[i] = byte('0' + r.Intn(10))
			}
			os.WriteFile(f, b, 0o644)
		}
		return "same size " + f
	case 2: // same size and the old time put back
		if plain() {
			fi, _ := os.Stat(f)
			b, _ := os.ReadFile(f)
			for i := range b {
				b[i] = byte('0' + r.Intn(10))
			}
			os.WriteFile(f, b, 0o644)
			os.Chtimes(f, fi.ModTime(), fi.ModTime())
		}
		return "hidden " + f
	case 3:
		if plain() {
			os.WriteFile(f, []byte(strings.Repeat("x", r.Intn(5000))), 0o644)
		}
		return "rewrite " + f
	case 4:
		os.Remove(f)
		return "delete " + f
	case 5:
		p := place()
		os.Rename(f, p)
		return "rename " + f + " to " + p
	case 6:
		if plain() {
			os.Chmod(f, []fs.FileMode{0o644, 0o755}[r.Intn(2)])
		}
		return "chmod " + f
	case 7:
		p := place()
		os.Symlink([]string{"nowhere", ".", "..", "a", "/nowhere-at-all/x"}[r.Intn(5)], p)
		return "symlink " + p
	case 8: // two folders change places
		if len(dirs) > 1 {
			a, b := dirs[r.Intn(len(dirs))], dirs[r.Intn(len(dirs))]
			tmp := filepath.Join(root, "swap-tmp")
			if os.Rename(a, tmp) == nil {
				if os.Rename(b, a) == nil {
					os.Rename(tmp, b)
				}
				os.Rename(tmp, a)
			}
			return "swap " + a + " " + b
		}
	case 9:
		if len(dirs) > 0 {
			d := dirs[r.Intn(len(dirs))]
			os.RemoveAll(d)
			if r.Intn(2) == 0 {
				os.WriteFile(d, []byte("now a file"), 0o644)
			}
			return "remove folder " + d
		}
	case 10: // a file becomes a folder
		os.Remove(f)
		os.MkdirAll(f, 0o755)
		os.WriteFile(filepath.Join(f, "in"), []byte("side"), 0o644)
		return "file to folder " + f
	case 11: // two files change places
		g := files[r.Intn(len(files))]
		os.Rename(f, f+".t")
		os.Rename(g, f)
		os.Rename(f+".t", g)
		return "swap files " + f + " " + g
	case 12:
		// Windows brings a folder's listing up to date only for the name written through.
		if runtime.GOOS != "windows" && plain() {
			os.Link(f, place())
		}
		return "link " + f
	case 13:
		p := place()
		for i := 0; i < 300; i++ {
			q := filepath.Join(p, fmt.Sprintf("%d-%s", i, strings.Repeat("n", r.Intn(200))))
			os.MkdirAll(p, 0o755)
			os.WriteFile(q, []byte(fmt.Sprint(i)), 0o644)
		}
		return "many in " + p
	}
	return "nothing"
}

// Random changes, and after each few: what Compare reports is what reading everything
// before and after shows, and the index holds what reading everything shows.
func TestRandomAgainstFullRead(t *testing.T) {
	s := *seed
	if s == 0 {
		s = time.Now().UnixNano()
	}
	t.Logf("-seed %d", s)
	r := rand.New(rand.NewSource(s))
	root, file := t.TempDir(), filepath.Join(t.TempDir(), "index")
	x := Load(nil)
	was := map[string]simple{}
	for round := 0; round < *rounds; round++ {
		var did []string
		for n := r.Intn(6); n > 0; n-- {
			did = append(did, tinker(t, r, root))
		}
		before := x.Bytes()
		is := naive(t, root, "a/b")
		files, touched := Compare(root, "a/b", x, func([]byte) {}, hashKeep)
		if got, want := told(files), diff(was, is); !slices.Equal(got, want) {
			t.Fatalf("round %d after %q:\n got %q\nwant %q", round, did, got, want)
		}
		if got := simpleTree(x.Tree()); !reflect.DeepEqual(got, is) {
			t.Fatalf("round %d: the index differs from a full read: %q", round, diff(is, got))
		}
		if !touched && len(files) > 0 {
			t.Fatal("changes, and an index that says it is the same")
		}
		if !touched && !reflect.DeepEqual(Load(before).Tree(), x.Tree()) {
			t.Fatal("the index changed and did not say so")
		}
		was = is
		switch r.Intn(4) {
		case 0:
			x = Load(x.Bytes())
		case 1, 2:
			want := x.Tree()
			must(t, x.Save(file, nil))
			var ok bool
			if x, ok = Open(file); !ok {
				t.Fatal("an index that was just saved cannot be opened")
			}
			if !reflect.DeepEqual(x.Tree(), want) {
				t.Fatal("the saved index is another")
			}
		}
	}
}

func TestWalkAgainstFullRead(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	root := t.TempDir()
	for i := 0; i < 200; i++ {
		tinker(t, r, root)
	}
	got, want := Walk(root, ""), naive(t, root, "")
	for p, e := range got {
		w, ok := want[p]
		if !ok || w.mode != e.Mode {
			t.Errorf("%q: %+v, want %+v", p, e, w)
		}
		fi, err := os.Lstat(filepath.Join(root, filepath.FromSlash(p)))
		must(t, err)
		if f, _ := factsOf(fi); f.mtime != e.Mtime || (runtime.GOOS != "windows" && (f.size != e.Size || f.ctime != e.Ctime || f.inode != e.Inode)) {
			t.Errorf("%q: stat gives %+v, the walk %+v", p, f, e)
		}
	}
	if len(got) != len(want) {
		t.Errorf("%d files, want %d", len(got), len(want))
	}
}

func TestQuietLookChangesNothing(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 500; i++ {
		write(t, filepath.Join(root, fmt.Sprint("d", i%20), fmt.Sprint(i)), "x")
	}
	time.Sleep(50 * time.Millisecond)
	x := Load(nil)
	Compare(root, "", x, nil, hashKeep)
	read := 0
	keep := func(p string, b []byte) (string, error) { read++; return hashKeep(p, b) }
	if files, touched := Compare(root, "", x, nil, keep); len(files) > 0 || touched || read > 0 {
		t.Fatal(files, touched, read)
	}
}

func TestIndexFile(t *testing.T) {
	root, file := t.TempDir(), filepath.Join(t.TempDir(), "index")
	for i := 0; i < 100; i++ {
		write(t, filepath.Join(root, fmt.Sprint("d", i%10), fmt.Sprint(i)), "x")
	}
	if x, ok := Open(file); ok || x.Lost {
		t.Fatal("no file: neither usable nor lost")
	}
	time.Sleep(50 * time.Millisecond) // or the next look reads them all again
	x := Load(nil)
	Compare(root, "", x, nil, hashKeep)
	must(t, x.Save(file, nil))
	first, _ := os.ReadFile(file)
	for i := 0; i < 3; i++ {
		write(t, filepath.Join(root, "d3", "note"), fmt.Sprint("note ", i))
		x, _ = Open(file)
		Compare(root, "", x, nil, hashKeep)
		must(t, x.Save(file, nil))
	}
	whole, _ := os.ReadFile(file)
	if string(whole[:len(first)]) != string(first) || len(whole) > len(first)+8000 {
		t.Fatal("a small change rewrote the index")
	}
	want := x.Tree()
	if y := Load(whole); y.Digest() != x.Digest() || y.Digest() == Load(first).Digest() {
		t.Fatal("the digest does not name the contents")
	}

	// A save that was cut off anywhere leaves an earlier look, never a wrong one.
	for n := len(first); n < len(whole); n += 13 {
		must(t, os.WriteFile(file, whole[:n], 0o600))
		y, ok := Open(file)
		if !ok {
			t.Fatal("cut off at", n, "and lost")
		}
		Compare(root, "", y, nil, hashKeep)
		must(t, y.Save(file, nil))
		z, ok := Open(file)
		if !ok || !reflect.DeepEqual(simpleTree(z.Tree()), simpleTree(want)) {
			t.Fatal("cut off at", n, "and not mended")
		}
	}
	// Damage in the middle is noticed.
	for n := 0; n < len(whole); n += 101 {
		bad := slices.Clone(whole)
		bad[n] ^= 0x10
		y := Load(bad)
		if !y.Lost && y.Digest() == x.Digest() {
			t.Fatal("byte", n, "changed and not noticed")
		}
	}
	if y := Load([]byte(">src\na.go\t100644 1 2 3 4\tabc\n")); !y.Lost || len(y.dirs) > 0 {
		t.Fatal("an old index was taken for a new one")
	}
	// Whoever keeps the digests knows the file at every moment.
	must(t, os.WriteFile(file, whole, 0o600))
	var known []string
	write(t, filepath.Join(root, "d4", "note"), "noted")
	Compare(root, "", x, nil, hashKeep)
	must(t, x.Save(file, func(old, now string) {
		y, _ := Open(file)
		if y.Digest() != old {
			t.Error("the old digest is not that of the file")
		}
		known = append(known, now)
	}))
	if y, _ := Open(file); len(known) != 1 || y.Digest() != known[0] {
		t.Error("the new digest is not that of the file")
	}
	// Many saves do not make the file grow without end.
	for i := 0; i < 300; i++ {
		write(t, filepath.Join(root, fmt.Sprint("d", i%10), "note"), fmt.Sprint("note ", i))
		Compare(root, "", x, nil, hashKeep)
		must(t, x.Save(file, nil))
	}
	if st, _ := os.Stat(file); st.Size() > int64(3*len(first)+80<<10) {
		t.Fatal("the index grew to", st.Size())
	}
}

// A panic in a goroutine would end the hook with exit code 2, which blocks the call.
func TestPanicReachesTheCaller(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 100; i++ {
		write(t, filepath.Join(root, fmt.Sprint("d", i%10), fmt.Sprint(i)), "x")
	}
	for name, f := range map[string]func(){
		"keep":  func() { Compare(root, "", Load(nil), nil, func(string, []byte) (string, error) { panic("oh") }) },
		"learn": func() { Compare(root, "", Load(nil), func([]byte) { panic("oh") }, hashKeep) },
		"walk":  func() { walk(root, "", func(string, *scan) { panic("oh") }) },
	} {
		func() {
			defer func() {
				if recover() != "oh" {
					t.Error(name, "lost the panic")
				}
			}()
			f()
		}()
	}
}

// Contents that cannot be stored count as unread, not as unchanged.
func TestKeepFails(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "a"), "1")
	x := Load(nil)
	Compare(root, "", x, nil, hashKeep)
	write(t, filepath.Join(root, "a"), "22")
	bad := func(string, []byte) (string, error) { return "", errors.New("disk full") }
	files, _ := Compare(root, "", x, nil, bad)
	if len(files) != 1 || !files[0].Unread || files[0].Before != hashOf([]byte("1")) {
		t.Fatal(files)
	}
	if files, _ = Compare(root, "", x, nil, bad); len(files) != 0 {
		t.Fatal("again:", files)
	}
	if files, _ = Compare(root, "", x, nil, hashKeep); len(files) != 1 || files[0].After != hashOf([]byte("22")) {
		t.Fatal(files)
	}
}
