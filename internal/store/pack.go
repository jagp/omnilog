package store

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// A pack is one file, objects/pack-<name>, written once and never changed:
//
//	"omnilog pack 1\n\n"
//	the contents, end to end
//	per content, in order of hash: sha256 (32 bytes), offset (8), length (8)
//	offset of that list (8), number of contents (8), "omnilog pack 1\n\n"
//
// Numbers are little-endian. It gets its name only when it is complete, so what a crash
// leaves is a tmp- file that nothing reads.
const (
	packMagic = "omnilog pack 1\n\n"
	rowLen    = 32 + 8 + 8
	footLen   = 8 + 8 + len(packMagic)
	maxRows   = 1 << 30 // bytes of list that a reader accepts

	fewest  = 16      // up to this many contents are stored as single files
	largest = 1 << 20 // so are contents of this size and more
)

var le = binary.LittleEndian

// Batch stores contents that belong together. Put may be called from several goroutines.
// Nothing is certain to be stored until Close returns nil.
type Batch struct {
	s Store

	mu    sync.Mutex
	few   map[string][]byte // until there are too many
	have  map[string]bool   // in this pack or an older one
	f     *os.File
	w     *bufio.Writer
	at    uint64
	rows  []byte
	fault error
}

func (s Store) Batch() *Batch { return &Batch{s: s, few: map[string][]byte{}} }

// Put takes b, which must not change until Close, and returns its name.
func (t *Batch) Put(b []byte) (string, error) {
	h := Sum(b)
	if len(b) >= largest {
		return h, t.s.put(h, b)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.few != nil {
		t.few[h] = b
		if len(t.few) > fewest {
			t.start()
			for h, b := range t.few {
				t.add(h, b)
			}
			t.few = nil
		}
		return h, t.fault
	}
	t.add(h, b)
	return h, t.fault
}

func (t *Batch) start() {
	if t.fault = os.MkdirAll(t.s.Dir, 0o700); t.fault != nil {
		return
	}
	t.have = map[string]bool{}
	for _, p := range t.s.packs(true) {
		for r := p.rows; len(r) > 0; r = r[rowLen:] {
			t.have[hex.EncodeToString(r[:32])] = true
		}
	}
	if t.f, t.fault = os.CreateTemp(t.s.Dir, "tmp-"); t.fault != nil {
		return
	}
	t.w = bufio.NewWriterSize(t.f, 256<<10)
	t.write([]byte(packMagic))
}

func (t *Batch) write(b []byte) {
	if t.fault == nil {
		_, t.fault = t.w.Write(b)
		t.at += uint64(len(b))
	}
}

func (t *Batch) add(h string, b []byte) {
	if t.fault != nil || t.have[h] {
		return
	}
	t.have[h] = true
	t.rows, _ = hex.AppendDecode(t.rows, []byte(h))
	t.rows = le.AppendUint64(t.rows, t.at)
	t.rows = le.AppendUint64(t.rows, uint64(len(b)))
	t.write(b)
}

type byHash []byte

func (r byHash) row(i int) []byte   { return r[i*rowLen : (i+1)*rowLen] }
func (r byHash) Len() int           { return len(r) / rowLen }
func (r byHash) Less(i, j int) bool { return bytes.Compare(r.row(i)[:32], r.row(j)[:32]) < 0 }
func (r byHash) Swap(i, j int) {
	var x [rowLen]byte
	copy(x[:], r.row(i))
	copy(r.row(i), r.row(j))
	copy(r.row(j), x[:])
}

// Close finishes the batch, which cannot be used again. After an error, contents that Put
// named may not be stored.
func (t *Batch) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	for h, b := range t.few {
		if t.fault == nil {
			t.fault = t.s.put(h, b)
		}
	}
	t.few = nil
	if t.f == nil {
		return t.fault
	}
	sort.Sort(byHash(t.rows))
	foot := le.AppendUint64(nil, t.at)
	foot = le.AppendUint64(foot, uint64(len(t.rows)/rowLen))
	t.write(t.rows)
	t.write(append(foot, packMagic...))
	if t.fault == nil {
		t.fault = t.w.Flush()
	}
	if err := t.f.Close(); t.fault == nil {
		t.fault = err
	}
	tmp := t.f.Name()
	t.f = nil
	if t.fault == nil && len(t.rows) > 0 {
		t.fault = os.Rename(tmp, filepath.Join(t.s.Dir, "pack-"+Sum(t.rows)[:32]))
		if t.fault == nil {
			return nil
		}
	}
	os.Remove(tmp)
	return t.fault
}

// pack is the list of one pack file, read once per process: packs never change. The
// contents are read, and checked, each time.
type pack struct {
	file string
	rows []byte
}

var (
	listed   = map[string][]*pack{} // by store folder
	listedMu sync.Mutex
)

// packs returns the packs of the store that were found before or, with fresh, those that
// are there now.
func (s Store) packs(fresh bool) []*pack {
	listedMu.Lock()
	defer listedMu.Unlock()
	was, ok := listed[s.Dir]
	if ok && !fresh {
		return was
	}
	known := map[string]*pack{}
	for _, p := range was {
		known[p.file] = p
	}
	kids, _ := os.ReadDir(s.Dir)
	var out []*pack
	for _, k := range kids {
		p := filepath.Join(s.Dir, k.Name())
		if strings.HasPrefix(k.Name(), "tmp-") {
			if fi, err := k.Info(); err == nil && time.Since(fi.ModTime()) > 24*time.Hour {
				os.Remove(p) // a crash left it
			}
		} else if strings.HasPrefix(k.Name(), "pack-") {
			if known[p] == nil {
				known[p] = &pack{p, readRows(p)}
			}
			if known[p].rows != nil {
				out = append(out, known[p])
			}
		}
	}
	listed[s.Dir] = out
	return out
}

// readRows reads a pack's list. A pack that is cut off or damaged there has none, so its
// contents count as missing.
func readRows(file string) []byte {
	f, size, err := openPlain(file)
	if err != nil {
		return nil
	}
	defer f.Close()
	if size < int64(len(packMagic)+footLen) {
		return nil
	}
	foot := make([]byte, footLen)
	if _, err := f.ReadAt(foot, size-int64(footLen)); err != nil || string(foot[16:]) != packMagic {
		return nil
	}
	at, n := le.Uint64(foot), le.Uint64(foot[8:])
	end := uint64(size) - uint64(footLen)
	if at > end || end-at > maxRows || (end-at)%rowLen != 0 || (end-at)/rowLen != n {
		return nil
	}
	rows := make([]byte, end-at)
	if _, err := f.ReadAt(rows, int64(at)); err != nil {
		return nil
	}
	for r := rows; len(r) > 0; r = r[rowLen:] {
		if from, size := le.Uint64(r[32:]), le.Uint64(r[40:]); from > at || size > at-from || size >= largest {
			return nil
		}
	}
	return rows
}

func (p *pack) get(h string) (b []byte, found bool) {
	want, _ := hex.DecodeString(h)
	rows := byHash(p.rows)
	i := sort.Search(rows.Len(), func(i int) bool { return bytes.Compare(rows.row(i)[:32], want) >= 0 })
	if i == rows.Len() || !bytes.Equal(rows.row(i)[:32], want) {
		return nil, false
	}
	f, _, err := openPlain(p.file)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	b = make([]byte, le.Uint64(rows.row(i)[40:]))
	if len(b) > 0 {
		if _, err := f.ReadAt(b, int64(le.Uint64(rows.row(i)[32:]))); err != nil {
			return nil, true
		}
	}
	return b, true
}

// unpack looks in the packs already known, then in those that came since.
func (s Store) unpack(h string) ([]byte, error) {
	err := errMissing
	for _, fresh := range []bool{false, true} {
		for _, p := range s.packs(fresh) {
			if b, found := p.get(h); found {
				if b != nil && Sum(b) == h {
					return b, nil
				}
				err = errChanged
			}
		}
	}
	return nil, err
}
