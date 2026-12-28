// Package watch finds which files of a project changed between two moments.
//
// It keeps an index (path, size, times, content name) beside the log and stats the tree
// against it, the way git does, so an unchanged file costs one stat and is never read.
package watch

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
	// Unread: it is there and could not be read. Hash is what it was before, if known.
	Unread bool
}

// same reports whether a stat proves that the file was not touched.
func (e Entry) same(o Entry) bool {
	return e.Ctime != -1 && !e.Unread && e.like(o)
}

func (e Entry) like(o Entry) bool {
	return e.Size == o.Size && e.Mtime == o.Mtime && e.Ctime == o.Ctime && e.Inode == o.Inode && e.Mode == o.Mode
}

// Tree is every watched file by path.
type Tree map[string]Entry

// Unwatched directories are caches and installed packages: large, rebuilt by tools, and
// not what anybody means by "the files the agent changed". A directory that carries the
// standard CACHEDIR.TAG file is a cache too.
var skipNames = map[string]bool{".git": true, "node_modules": true, "__pycache__": true, ".omnilog": true, ".tox": true, ".nox": true, ".hg": true, ".svn": true,
	// These mark themselves as caches only after they have begun to write.
	".mypy_cache": true, ".pytest_cache": true, ".ruff_cache": true}

// Rel is the path, as the walk of root names it, of the file at full; ok is false when the
// walk would not see it.
func Rel(root, full string) (string, bool) {
	in := func(root, full string) (string, bool) {
		rel, err := filepath.Rel(root, full)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "", false
		}
		dir := root
		parts := strings.Split(filepath.Dir(rel), string(filepath.Separator))
		for _, p := range parts {
			dir = filepath.Join(dir, p)
			if p == "." {
				continue
			}
			if fi, err := os.Lstat(dir); err == nil && fi.Mode()&os.ModeSymlink != 0 {
				return "", false
			}
			kids, _ := os.ReadDir(dir)
			if skipDir(p, kids) {
				return "", false
			}
		}
		return filepath.ToSlash(rel), true
	}
	if rel, ok := in(root, full); ok {
		return rel, true
	}
	// The same place by another name (/tmp and /private/tmp on a Mac).
	r, e1 := filepath.EvalSymlinks(root)
	// A new file's folder may not exist yet: resolve the nearest one that does.
	d, rest := filepath.Dir(full), filepath.Base(full)
	for {
		if real, err := filepath.EvalSymlinks(d); err == nil {
			if e1 != nil {
				return "", false
			}
			return in(r, filepath.Join(real, rest))
		}
		up := filepath.Dir(d)
		if up == d {
			return "", false
		}
		d, rest = up, filepath.Join(filepath.Base(d), rest)
	}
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
	walk(root, skip, func(rel string, s *scan) {
		if s == nil {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		for i := range s.items {
			if k := &s.items[i]; k.kind == isFile {
				p := join(rel, string(s.name(k)))
				out[p] = k.entry(p)
			}
		}
	})
	return out
}

// EmptyDirs lists the watched folders that hold nothing, not even an unwatched folder's
// name. No other record would show that they exist.
func EmptyDirs(root string) []any {
	var mu sync.Mutex
	var dirs []string
	full := map[string]bool{"": true}
	walk(root, "", func(rel string, s *scan) {
		mu.Lock()
		defer mu.Unlock()
		dirs = append(dirs, rel)
		up := rel
		if s != nil && len(s.items) == 0 {
			up = parent(up)
		}
		for ; !full[up]; up = parent(up) {
			full[up] = true
		}
	})
	sort.Strings(dirs)
	var out []any
	for _, d := range dirs {
		if !full[d] {
			out = append(out, d)
		}
	}
	return out
}

func parent(rel string) string { return rel[:max(0, strings.LastIndexByte(rel, '/'))] }

func entry(p string, fi os.FileInfo) (Entry, bool) {
	f, ok := factsOf(fi)
	return f.entry(p), ok
}

var errChanged = errors.New("changed while it was read")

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
		f, err := plain(full)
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
	b, err := slurp(full, e.Size)
	if err != nil {
		return err
	}
	e.Hash, err = keep(e.Path, b)
	return err
}

// One looks at a single file, watched or not. ok is false when it does not exist, and when
// it cannot be read, which the entry then says.
func One(full, name string, keep Keep) (Entry, bool) {
	fi, err := os.Lstat(full)
	if err != nil {
		return Entry{}, false
	}
	e, ok := entry(name, fi)
	if !ok {
		return e, false
	}
	if err := Read(full, &e, keep); err != nil {
		e.Hash, e.Unread = "", !gone(err)
		return e, false
	}
	return e, true
}

// held is how much of the new contents Compare keeps in memory between learn and keep,
// to spare a second read.
const held = 128 << 20

// Compare walks root, reads what a stat cannot clear, updates x and returns what changed,
// sorted by path. touched says that x itself changed. learn sees every new content before
// keep stores any, so that a secret one file gives away is also removed from the others.
//
// What is there but cannot be read (no permission, or locked by another program) is
// reported once as Unread, and again when its stat changes or when it can be read. For a
// folder that goes for every file that was known in it, and for the folder itself, whose
// path then ends in a slash.
func Compare(root, skip string, x *Index, learn func([]byte), keep Keep) (changed []ledger.File, touched bool) {
	type folder struct {
		dir  string
		all  []Entry
		todo []int // positions in all that must be read
		lost []int // positions in all of files without a stat
		old  map[string]Entry
	}
	var (
		mu      sync.Mutex
		folders []*folder
		shut    []string // folders that cannot be listed
		began   = time.Now()
	)
	for _, b := range x.dirs {
		b.seen = false
	}
	walk(root, skip, func(dir string, s *scan) {
		b := x.dirs[dir]
		if s == nil {
			mu.Lock()
			shut = append(shut, dir)
			mu.Unlock()
			return
		}
		var rec []byte
		if b != nil {
			b.seen = true
			rec = b.rec
		}
		if unchanged(rec, s) {
			return
		}
		f := &folder{dir: dir, all: make([]Entry, 0, len(s.items)), old: make(map[string]Entry, len(s.items))}
		for _, e := range decode(dir, rec) {
			f.old[e.Path] = e
		}
		for i := range s.items {
			k := &s.items[i]
			p := join(dir, string(s.name(k)))
			o, had := f.old[p]
			e := k.entry(p)
			if k.kind == isUnclear {
				if had {
					e = o // with the stat it had
					e.Unread = false
				}
				f.lost = append(f.lost, len(f.all))
				f.all = append(f.all, e)
				continue
			}
			if had && o.same(e) {
				e.Hash, e.Big = o.Hash, o.Big
			} else {
				f.todo = append(f.todo, len(f.all))
			}
			f.all = append(f.all, e)
		}
		mu.Lock()
		folders = append(folders, f)
		mu.Unlock()
	})
	cannot := func(e Entry) {
		changed = append(changed, ledger.File{Path: e.Path, Before: e.Hash, Mode: e.Mode, Bytes: e.Size, Unread: true, Unstored: e.Big})
	}
	for _, dir := range shut {
		if x.dirs[dir] == nil {
			x.dirs[dir] = &block{} // for the mark below
		}
	}
	for dir, b := range x.dirs {
		if b.seen {
			continue
		}
		es := decode(dir, b.rec)
		if !within(dir, shut) {
			for _, o := range es {
				if !isMark(o.Path) {
					changed = append(changed, ledger.File{Path: o.Path, Before: o.Hash, Unstored: o.Big})
				}
			}
			x.put(dir, nil)
			touched = true
			continue
		}
		news := false
		for i := range es {
			if !es[i].Unread {
				es[i].Unread, news = true, true
				cannot(es[i])
			}
		}
		if slices.Contains(shut, dir) && !slices.ContainsFunc(es, func(e Entry) bool { return isMark(e.Path) }) {
			es, news = append(es, Entry{Path: folderMark(dir), Unread: true}), true
			changed = append(changed, ledger.File{Path: folderMark(dir), Unread: true})
		}
		if news {
			x.put(dir, encode(es))
			touched = true
		}
	}

	type job struct {
		*Entry
		raw []byte
		err error
	}
	var todo []job
	for _, f := range folders {
		for _, i := range f.todo {
			todo = append(todo, job{Entry: &f.all[i]})
		}
	}
	if learn != nil && len(todo) > 1 {
		var used atomic.Int64
		par(len(todo), func(i int) {
			if j := &todo[i]; j.Mode != "120000" && j.Size <= MaxFile {
				if b, err := slurp(full(root, j.Path), j.Size); err == nil {
					learn(b)
					if used.Add(int64(cap(b))) <= held {
						j.raw = b
					}
				}
			}
		})
	}
	par(len(todo), func(i int) {
		j := &todo[i]
		if j.raw != nil {
			j.Hash, j.err = keep(j.Path, j.raw)
			j.raw = nil
		} else {
			j.err = Read(full(root, j.Path), j.Entry, keep)
		}
	})
	for _, f := range folders {
		for _, i := range f.lost {
			e := &f.all[i]
			if o := f.old[e.Path]; !o.Unread {
				cannot(*e)
			}
			e.Unread = true
		}
		all := f.all[:0]
		next := 0
		for i, e := range f.all {
			if next == len(f.todo) || f.todo[next] != i {
				all = append(all, e)
				delete(f.old, e.Path)
				continue
			}
			next++
			o, had := f.old[e.Path]
			delete(f.old, e.Path)
			err := todo[0].err
			todo = todo[1:]
			if err != nil && (gone(err) || errors.Is(err, errChanged)) {
				// Not what the walk saw any more: the next look sees what became of it.
				if had {
					o.Ctime = -1
					all = append(all, o)
				}
				continue
			}
			if err != nil {
				e.Hash, e.Big, e.Unread = o.Hash, o.Big, true
				if !o.Unread || !o.like(e) {
					cannot(e)
				}
				all = append(all, e)
				continue
			}
			if racy(e, began) {
				e.Ctime = -1
			}
			all = append(all, e)
			if had && !o.Unread && o.Hash == e.Hash && o.Mode == e.Mode {
				continue
			}
			changed = append(changed, ledger.File{Path: e.Path, Before: o.Hash, After: e.Hash, Mode: e.Mode, Bytes: e.Size, Unstored: e.Big || o.Big})
		}
		for _, o := range f.old {
			if isMark(o.Path) {
				continue
			}
			changed = append(changed, ledger.File{Path: o.Path, Before: o.Hash, Unstored: o.Big})
		}
		var was []byte
		if b := x.dirs[f.dir]; b != nil {
			was = b.rec
		}
		if rec := encode(all); !bytes.Equal(rec, was) {
			x.put(f.dir, rec)
			touched = true
		}
	}
	sort.Slice(changed, func(i, j int) bool { return changed[i].Path < changed[j].Path })
	return changed, touched
}

func full(root, p string) string { return root + string(os.PathSeparator) + native(p) }

// racy reports whether a file was written so shortly before the look began that another
// write could leave the same times. Such a file is read again next time (git calls these
// "racily clean"). Times in whole seconds come from a file system that keeps no more.
func racy(e Entry, began time.Time) bool {
	const s = int64(time.Second)
	tick := 20 * time.Millisecond
	if e.Mtime%s == 0 && e.Ctime%s == 0 {
		tick = 2100 * time.Millisecond
	}
	fresh := began.Add(-tick).UnixNano()
	return e.Mtime > fresh || e.Ctime > fresh
}

func within(dir string, tops []string) bool {
	for _, t := range tops {
		if t == "" || dir == t || strings.HasPrefix(dir, t+"/") {
			return true
		}
	}
	return false
}

func par(n int, f func(int)) {
	if n < 4 {
		for i := 0; i < n; i++ {
			f(i)
		}
		return
	}
	var (
		wg   sync.WaitGroup
		next atomic.Int64
		fell fell
	)
	for w := 0; w < min(n, 2*runtime.GOMAXPROCS(0)); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer fell.catch()
			for i := int(next.Add(1)) - 1; i < n; i = int(next.Add(1)) - 1 {
				f(i)
			}
		}()
	}
	wg.Wait()
	fell.again()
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
