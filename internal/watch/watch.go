// Package watch finds which files of a project changed between two moments.
//
// It keeps an index (path, size, times, content name) beside the log and stats the tree
// against it, the way git does, so an unchanged file costs one stat and is never read.
package watch

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jagp/omnilog/internal/ledger"
)

// MaxFile is the largest file whose contents are kept; larger ones are fingerprinted.
const MaxFile = 16 << 20

type Entry struct {
	Path  string // slash-separated, relative to the project
	Mode  string // 100644, 100755 or 120000 (symlink)
	Size  int64
	Mtime int64 // unix ns
	Ctime int64 // unix ns, 0 where the system has none; -1 forces a re-read
	Inode uint64
	Hash  string
	Big   bool
}

// same reports whether a stat proves that the file was not touched.
func (e Entry) same(o Entry) bool {
	return e.Ctime != -1 && e.Size == o.Size && e.Mtime == o.Mtime && e.Ctime == o.Ctime && e.Inode == o.Inode && e.Mode == o.Mode
}

// Tree is every watched file by path.
type Tree map[string]Entry

// Unwatched directories are caches and installed packages: large, rebuilt by tools, and
// not what anybody means by "the files the agent changed". A directory that carries the
// standard CACHEDIR.TAG file is a cache too.
var skipNames = map[string]bool{".git": true, "node_modules": true, "__pycache__": true, ".omnilog": true, ".tox": true, ".nox": true, ".hg": true, ".svn": true}

// Watched reports whether the walk of root would see the file at full.
func Watched(root, full string) bool {
	in := func(root, full string) bool {
		rel, err := filepath.Rel(root, full)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return false
		}
		dir := root
		parts := strings.Split(filepath.Dir(rel), string(filepath.Separator))
		for _, p := range parts {
			dir = filepath.Join(dir, p)
			if p == "." {
				continue
			}
			if fi, err := os.Lstat(dir); err == nil && fi.Mode()&os.ModeSymlink != 0 {
				return false
			}
			kids, _ := os.ReadDir(dir)
			if skipDir(p, kids) {
				return false
			}
		}
		return true
	}
	if in(root, full) {
		return true
	}
	// The same place by another name (/tmp and /private/tmp on a Mac).
	r, e1 := filepath.EvalSymlinks(root)
	d, e2 := filepath.EvalSymlinks(filepath.Dir(full))
	return e1 == nil && e2 == nil && in(r, filepath.Join(d, filepath.Base(full)))
}

func skipDir(name string, kids []os.DirEntry) bool {
	if skipNames[name] {
		return true
	}
	for _, k := range kids {
		switch k.Name() {
		case "CACHEDIR.TAG", "pyvenv.cfg":
			return true
		}
	}
	return false
}

// Walk stats every watched file under root. skip names one more path (the log's folder).
func Walk(root string, skip string) Tree {
	out := Tree{}
	var mu sync.Mutex
	each(root, skip, func(_ string, es []Entry) {
		mu.Lock()
		for _, e := range es {
			out[e.Path] = e
		}
		mu.Unlock()
	})
	return out
}

// each calls f, from several goroutines, with the files of every watched folder.
func each(root, skip string, f func(dir string, es []Entry)) {
	var wg sync.WaitGroup
	sema := make(chan struct{}, 2*runtime.GOMAXPROCS(0)+2)
	var visit func(rel string)
	visit = func(rel string) {
		full := filepath.Join(root, filepath.FromSlash(rel))
		dir, kids := list(full)
		defer dir.Close()
		if rel != "" && skipDir(filepath.Base(full), kids) {
			return
		}
		es := make([]Entry, 0, len(kids))
		var later []string // folders with no free goroutine: after this one
		for _, k := range kids {
			p := k.Name()
			if rel != "" {
				p = rel + "/" + p
			}
			if k.IsDir() {
				if skipNames[k.Name()] || (skip != "" && p == skip) {
					continue
				}
				wg.Add(1)
				select {
				case sema <- struct{}{}:
					go func() { visit(p); <-sema; wg.Done() }()
				default:
					later = append(later, p)
				}
				continue
			}
			if rel == "" && k.Name() == ".git" { // a worktree's .git is a file
				continue
			}
			if e, ok := stat(dir, k, p); ok {
				es = append(es, e)
			}
		}
		dir.Close()
		f(rel, es)
		for _, p := range later {
			visit(p)
			wg.Done()
		}
	}
	visit("")
	wg.Wait()
}

// list opens a folder and reads its names in order. The open folder makes each stat cheap.
func list(full string) (*os.File, []os.DirEntry) {
	d, err := os.Open(full)
	if err != nil {
		return nil, nil
	}
	kids, _ := d.ReadDir(-1)
	sort.Slice(kids, func(i, j int) bool { return kids[i].Name() < kids[j].Name() })
	return d, kids
}

func statInfo(k os.DirEntry, p string) (Entry, bool) {
	fi, err := k.Info()
	if err != nil {
		return Entry{}, false
	}
	return entry(p, fi)
}

func entry(p string, fi os.FileInfo) (Entry, bool) {
	e := Entry{Path: p, Size: fi.Size(), Mtime: fi.ModTime().UnixNano(), Mode: "100644"}
	switch m := fi.Mode(); {
	case m&os.ModeSymlink != 0:
		e.Mode = "120000"
	case !m.IsRegular():
		return e, false
	case m&0o100 != 0 && runtime.GOOS != "windows":
		e.Mode = "100755"
	}
	e.Ctime, e.Inode = sys(fi)
	return e, true
}

// Keep turns file contents into a stored name (redact, then store).
type Keep func(path string, raw []byte) (string, error)

// Read fills in Hash for one file.
func Read(full string, e *Entry, keep Keep) error {
	if e.Mode == "120000" {
		t, err := os.Readlink(full)
		if err != nil {
			return err
		}
		e.Hash, err = keep(e.Path, []byte(filepath.ToSlash(t)))
		return err
	}
	if e.Size > MaxFile {
		f, err := os.Open(full)
		if err != nil {
			return err
		}
		defer f.Close()
		h := sha256.New()
		if _, err = io.Copy(h, f); err != nil {
			return err
		}
		e.Hash, e.Big = hex.EncodeToString(h.Sum(nil)), true
		return nil
	}
	b, err := os.ReadFile(full)
	if err != nil {
		return err
	}
	e.Hash, err = keep(e.Path, b)
	return err
}

// One looks at a single file, watched or not. ok is false when it does not exist.
func One(full, name string, keep Keep) (Entry, bool) {
	fi, err := os.Lstat(full)
	if err != nil {
		return Entry{}, false
	}
	e, ok := entry(name, fi)
	if !ok || Read(full, &e, keep) != nil {
		return e, false
	}
	return e, true
}

// Compare walks root, reads what a stat cannot clear, updates x and returns what changed,
// sorted by path. touched says that x itself changed. learn sees every new content before
// keep stores any, so that a secret one file gives away is also removed from the others.
func Compare(root, skip string, x *Index, learn func([]byte), keep Keep) (changed []ledger.File, touched bool) {
	type folder struct {
		dir  string
		all  []Entry
		todo []int // positions in all that must be read
		old  map[string]Entry
	}
	var (
		mu      sync.Mutex
		folders []*folder
		visited = map[string]bool{}
		began   = time.Now()
	)
	each(root, skip, func(dir string, es []Entry) {
		sec := x.dirs[dir]
		clean := sectionSame(sec, es)
		mu.Lock()
		visited[dir] = true
		mu.Unlock()
		if clean {
			return
		}
		f := &folder{dir: dir, all: es, old: map[string]Entry{}}
		for _, e := range decodeSection(dir, sec) {
			f.old[e.Path] = e
		}
		for i, e := range es {
			if o, ok := f.old[e.Path]; ok && o.same(e) {
				f.all[i].Hash, f.all[i].Big = o.Hash, o.Big
			} else {
				f.todo = append(f.todo, i)
			}
		}
		mu.Lock()
		folders = append(folders, f)
		mu.Unlock()
	})
	for dir, sec := range x.dirs {
		if visited[dir] {
			continue
		}
		for _, o := range decodeSection(dir, sec) {
			changed = append(changed, ledger.File{Path: o.Path, Before: o.Hash, Unstored: o.Big})
		}
		delete(x.dirs, dir)
		touched = true
	}

	var todo []*Entry
	for _, f := range folders {
		for _, i := range f.todo {
			todo = append(todo, &f.all[i])
		}
	}
	if learn != nil && len(todo) > 1 {
		par(len(todo), func(i int) {
			if e := todo[i]; e.Mode != "120000" && e.Size <= MaxFile {
				if b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(e.Path))); err == nil {
					learn(b)
				}
			}
		})
	}
	par(len(todo), func(i int) {
		if Read(filepath.Join(root, filepath.FromSlash(todo[i].Path)), todo[i], keep) != nil {
			todo[i].Hash = ""
		}
	})
	// A file written in the same clock tick as this look could change again unseen, so
	// a very fresh one is read again next time (git calls these "racily clean").
	fresh := began.Add(-20 * time.Millisecond).UnixNano()
	for _, f := range folders {
		touched = true
		for _, i := range f.todo {
			e := &f.all[i]
			o, had := f.old[e.Path]
			if e.Hash == "" { // vanished or unreadable between the walk and the read
				if had {
					*e = o
				}
				continue
			}
			if e.Mtime > fresh || e.Ctime > fresh {
				e.Ctime = -1
			}
			if had && o.Hash == e.Hash && o.Mode == e.Mode {
				continue
			}
			changed = append(changed, ledger.File{Path: e.Path, Before: o.Hash, After: e.Hash, Mode: e.Mode, Bytes: e.Size, Unstored: e.Big || o.Big})
		}
		for _, e := range f.all {
			delete(f.old, e.Path)
		}
		for _, o := range f.old {
			changed = append(changed, ledger.File{Path: o.Path, Before: o.Hash, Unstored: o.Big})
		}
		if sec := encodeSection(f.all); len(sec) > 0 {
			x.dirs[f.dir] = sec
		} else {
			delete(x.dirs, f.dir)
		}
	}
	sort.Slice(changed, func(i, j int) bool { return changed[i].Path < changed[j].Path })
	return changed, touched
}

func par(n int, f func(int)) {
	if n < 4 {
		for i := 0; i < n; i++ {
			f(i)
		}
		return
	}
	var wg sync.WaitGroup
	next := make(chan int, n)
	for i := 0; i < n; i++ {
		next <- i
	}
	close(next)
	for w := 0; w < min(n, 2*runtime.GOMAXPROCS(0)); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				f(i)
			}
		}()
	}
	wg.Wait()
}

// A tree list, as stored for each session: one line per file, the path last because it may
// hold anything.

func quoted(out []byte, p string) []byte {
	if strings.ContainsAny(p, "\n\"\r\t") || strings.HasPrefix(p, ">") {
		return strconv.AppendQuote(out, p)
	}
	return append(out, p...)
}

func unquoted(p string) string {
	if strings.HasPrefix(p, `"`) {
		if q, err := strconv.Unquote(p); err == nil {
			return q
		}
	}
	return p
}

func (x Tree) Encode() []byte {
	paths := make([]string, 0, len(x))
	for p := range x {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	out := make([]byte, 0, len(x)*140)
	for _, p := range paths {
		e := x[p]
		out = append(out, e.Hash...)
		if e.Big {
			out = append(out, '!')
		}
		out = append(out, ' ')
		out = append(out, e.Mode...)
		out = append(out, ' ')
		out = strconv.AppendInt(out, e.Size, 10)
		out = append(out, ' ')
		out = strconv.AppendInt(out, e.Mtime, 10)
		out = append(out, '\t')
		out = append(quoted(out, p), '\n')
	}
	return out
}

func Decode(b []byte) Tree {
	x := make(Tree, bytes.Count(b, []byte("\n")))
	for _, l := range strings.Split(string(b), "\n") {
		head, p, ok := strings.Cut(l, "\t")
		f := strings.Split(head, " ")
		if !ok || len(f) != 4 {
			continue
		}
		e := Entry{Path: unquoted(p), Mode: f[1], Hash: strings.TrimSuffix(f[0], "!"), Big: strings.HasSuffix(f[0], "!")}
		e.Size, _ = strconv.ParseInt(f[2], 10, 64)
		e.Mtime, _ = strconv.ParseInt(f[3], 10, 64)
		x[e.Path] = e
	}
	return x
}
