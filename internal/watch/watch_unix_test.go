//go:build unix

package watch

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jagp/omnilog/internal/ledger"
)

func TestOddThingsInTheTree(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "d", "file"), "x")
	must(t, syscall.Mkfifo(filepath.Join(root, "d", "pipe"), 0o644))
	must(t, os.Symlink("..", filepath.Join(root, "d", "loop")))
	must(t, os.Symlink("self", filepath.Join(root, "d", "self")))
	must(t, os.Symlink("pipe", filepath.Join(root, "d", "to-pipe")))
	must(t, os.Symlink("/dev/zero", filepath.Join(root, "d", "to-zero")))
	old, _ := os.Getwd()
	must(t, os.Chdir(filepath.Join(root, "d"))) // a socket's path has to be short
	l, err := net.Listen("unix", "sock")
	must(t, os.Chdir(old))
	must(t, err)
	defer l.Close()

	done := make(chan []ledger.File)
	go func() {
		files, _ := Compare(root, "", Load(nil), func([]byte) {}, hashKeep)
		done <- files
	}()
	select {
	case files := <-done:
		var got []string
		for _, f := range files {
			got = append(got, f.Path)
		}
		if want := []string{"d/file", "d/loop", "d/self", "d/to-pipe", "d/to-zero"}; !slices.Equal(got, want) {
			t.Fatal(got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("hangs")
	}
	// What took a file's place after the walk is not waited for, nor followed.
	for _, n := range []string{"pipe", "to-pipe", "to-zero"} {
		e := Entry{Path: n, Mode: "100644"}
		if Read(filepath.Join(root, "d", n), &e, hashKeep) == nil {
			t.Error(n, "was read")
		}
		e.Size = MaxFile + 1
		if Read(filepath.Join(root, "d", n), &e, hashKeep) == nil {
			t.Error(n, "was read as a large file")
		}
	}
}

func TestVeryLongPaths(t *testing.T) {
	root := t.TempDir()
	p, long := root, 3000
	if runtime.GOOS == "darwin" { // the system itself takes no path over 1024
		long = 700
	}
	for len(p) < long {
		p = filepath.Join(p, strings.Repeat("d", 200))
	}
	write(t, filepath.Join(p, "file"), "x")
	if files, _ := Compare(root, "", Load(nil), nil, hashKeep); len(files) != 1 {
		t.Fatal(files)
	}
}

func say(fs []ledger.File) string {
	var out []string
	for _, f := range fs {
		s := f.Path + ":" + f.Before + ">" + f.After
		if f.Unread {
			s += "?"
		}
		out = append(out, s)
	}
	return strings.Join(out, " ")
}

func TestUnreadable(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads everything")
	}
	text := func(_ string, b []byte) (string, error) { // short names for the messages below
		return strings.Repeat("0", 64-len(b)) + string(b), nil
	}
	short := strings.NewReplacer(strings.Repeat("0", 63), "")
	root, file := t.TempDir(), filepath.Join(t.TempDir(), "index")
	a, d := filepath.Join(root, "a"), filepath.Join(root, "d")
	write(t, a, "1")
	write(t, filepath.Join(d, "x"), "2")
	write(t, filepath.Join(d, "e", "y"), "3")
	x := Load(nil)
	look := func(want string) {
		t.Helper()
		for _, w := range []string{want, ""} { // each thing is said once
			files, _ := Compare(root, "", x, nil, text)
			if got := short.Replace(say(files)); got != w {
				t.Fatalf("got %q, want %q", got, w)
			}
			must(t, x.Save(file, nil))
			x, _ = Open(file)
		}
	}
	look("a:>1 d/e/y:>3 d/x:>2")

	write(t, a, "4")
	must(t, os.Chmod(a, 0))
	look("a:1>?")
	if x.Tree()["a"].Hash != "" || !slices.Equal(x.Unread(), []string{"a"}) {
		t.Fatal(x.Tree(), x.Unread())
	}
	must(t, os.Chtimes(a, time.Now(), time.Now().Add(-time.Hour)))
	look("a:1>?")
	must(t, os.Chmod(a, 0o644))
	look("a:1>4")
	must(t, os.Chmod(a, 0))
	look("a:4>?")
	must(t, os.Remove(a))
	look("a:4>")
	write(t, a, "5")
	must(t, os.Chmod(a, 0))
	look("a:>?")
	must(t, os.Chmod(a, 0o644))
	look("a:>5")

	// A folder that cannot be listed, with all below it.
	write(t, filepath.Join(d, "x"), "6")
	must(t, os.Chmod(d, 0))
	look("d/:>? d/e/y:3>? d/x:2>?")
	must(t, os.Chmod(d, 0o755))
	look("d/e/y:3>3 d/x:2>6")
	// One that can be listed but not entered.
	must(t, os.Chmod(d, 0o644))
	look("d/e/:>? d/e/y:3>? d/x:6>?")
	must(t, os.Chmod(d, 0o755))
	look("d/e/y:3>3 d/x:6>6")
	// The project itself.
	must(t, os.Chmod(root, 0))
	look("./:>? a:5>? d/e/y:3>? d/x:6>?")
	must(t, os.Chmod(root, 0o755))
	look("a:5>5 d/e/y:3>3 d/x:6>6")
	must(t, os.Chmod(d, 0))
	look("d/:>? d/e/y:3>? d/x:6>?")
	must(t, os.Rename(d, filepath.Join(root, "f")))
	look("d/e/y:3> d/x:6> f/:>?")
	must(t, os.Chmod(filepath.Join(root, "f"), 0o755))
	look("f/e/y:>3 f/x:>6")
}

func TestOne(t *testing.T) {
	dir := t.TempDir()
	if e, ok := One(filepath.Join(dir, "none"), "n", hashKeep); ok || e.Unread {
		t.Fatal(e, ok)
	}
	write(t, filepath.Join(dir, "a"), "1")
	if e, ok := One(filepath.Join(dir, "a"), "n", hashKeep); !ok || e.Hash != hashOf([]byte("1")) {
		t.Fatal(e, ok)
	}
	if e, ok := One("/dev/zero", "n", hashKeep); ok || e.Hash != "" {
		t.Fatal(e, ok)
	}
	if os.Getuid() != 0 {
		must(t, os.Chmod(filepath.Join(dir, "a"), 0))
		if e, ok := One(filepath.Join(dir, "a"), "n", hashKeep); ok || !e.Unread {
			t.Fatal(e, ok)
		}
	}
}
