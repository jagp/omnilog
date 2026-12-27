package watch

import (
	"os"
	"runtime"
	"sync"
)

// scan is one folder's contents, in buffers that a worker uses again for the next folder.
type scan struct {
	raw   []byte // what the system wrote, or the names
	items []item
	os    osScan
}

type item struct {
	facts
	at, n int32 // the name, in raw
	kind  uint8
}

const (
	isFile = iota // or a symlink
	isDir
	isUnclear // the name is there, but its facts could not be read
)

func (s *scan) name(k *item) []byte { return s.raw[k.at : k.at+k.n] }

func (s *scan) marked() bool {
	for i := range s.items {
		switch k := &s.items[i]; string(s.name(k)) {
		case "CACHEDIR.TAG", "pyvenv.cfg":
			return true
		}
	}
	return false
}

// fill lists the folder with os.ReadDir: the way for systems without a faster one, and
// where the faster one failed.
func (s *scan) fill(full string) error {
	s.raw, s.items = s.raw[:0], s.items[:0]
	kids, err := os.ReadDir(full)
	if err != nil {
		return err
	}
	for _, k := range kids {
		it := item{at: int32(len(s.raw)), n: int32(len(k.Name()))}
		if k.IsDir() {
			it.kind = isDir
		} else if fi, err := k.Info(); os.IsNotExist(err) {
			continue
		} else if err != nil {
			it.kind = isUnclear
		} else if f, ok := factsOf(fi); ok {
			it.facts = f
		} else if fi.IsDir() {
			it.kind = isDir
		} else {
			continue // a pipe, a socket, a device
		}
		s.raw = append(s.raw, k.Name()...)
		s.items = append(s.items, it)
	}
	return nil
}

func factsOf(fi os.FileInfo) (facts, bool) {
	f := facts{size: fi.Size(), mtime: fi.ModTime().UnixNano()}
	switch m := fi.Mode(); {
	case m&os.ModeSymlink != 0:
		f.mode = 2
	case !m.IsRegular():
		return f, false
	case m&0o100 != 0 && runtime.GOOS != "windows":
		f.mode = 1
	}
	f.ctime, f.inode = sys(fi)
	return f, true
}

func (f *facts) entry(p string) Entry {
	return Entry{Path: p, Mode: modes[f.mode], Size: f.size, Mtime: f.mtime, Ctime: f.ctime, Inode: f.inode}
}

// walk calls f, from several goroutines, with every watched folder. s is only valid during
// the call. A folder that is there but cannot be read has a nil s.
func walk(root, skip string, f func(rel string, s *scan)) {
	w := &walker{root: root, skip: skip, f: f, max: runtime.GOMAXPROCS(0), queue: []string{""}, workers: 1}
	w.more.L = &w.mu
	w.work()
	w.done.Wait()
	w.fell.again()
}

type walker struct {
	root, skip string
	f          func(string, *scan)
	max        int
	fell       fell
	done       sync.WaitGroup

	mu      sync.Mutex
	more    sync.Cond
	queue   []string
	busy    int
	workers int
}

func (w *walker) work() {
	s := &scan{}
	w.mu.Lock()
	for {
		for len(w.queue) == 0 && w.busy > 0 {
			w.more.Wait()
		}
		if len(w.queue) == 0 {
			break
		}
		rel := w.queue[len(w.queue)-1]
		w.queue = w.queue[:len(w.queue)-1]
		w.busy++
		w.mu.Unlock()
		var kids []string
		func() {
			defer w.fell.catch()
			kids = w.visit(s, rel)
		}()
		w.mu.Lock()
		w.busy--
		w.queue = append(w.queue, kids...)
		for i := 1; i < len(kids) && w.workers < w.max; i++ {
			w.workers++
			w.done.Add(1)
			go func() { defer w.done.Done(); w.work() }()
		}
		if len(kids) > 1 || (len(w.queue) == 0 && w.busy == 0) {
			w.more.Broadcast()
		}
	}
	w.mu.Unlock()
}

func (w *walker) visit(s *scan, rel string) (kids []string) {
	full := w.root
	if rel != "" {
		full += string(os.PathSeparator) + native(rel)
	}
	if err := s.list(full, rel != ""); err != nil {
		if !gone(err) {
			w.f(rel, nil)
		}
		return nil
	}
	if rel != "" && s.marked() {
		return nil
	}
	keep := s.items[:0]
	for i := range s.items {
		k := s.items[i]
		name := s.name(&k)
		if k.kind == isDir {
			if skipNames[string(name)] {
				continue
			}
			if p := join(rel, string(name)); w.skip == "" || p != w.skip {
				kids = append(kids, p)
			}
			continue
		}
		if rel == "" && string(name) == ".git" { // a worktree's .git is a file
			continue
		}
		keep = append(keep, k)
	}
	s.items = keep
	w.f(rel, s)
	return kids
}

// fell carries a panic out of a goroutine to the one that waits for it. There the hook's
// own guard catches it; in the goroutine it would end the program with exit code 2, which
// Claude Code takes as "block this call".
type fell struct {
	mu  sync.Mutex
	was any
}

func (f *fell) catch() {
	if p := recover(); p != nil {
		f.mu.Lock()
		f.was = p
		f.mu.Unlock()
	}
}

func (f *fell) again() {
	if f.was != nil {
		panic(f.was)
	}
}
