package watch

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"sort"
	"strings"
	"sync/atomic"
	"unsafe"

	"github.com/jagp/omnilog/internal/safe"
)

// Index is the last look at a project: for each folder one block of bytes, with a fixed
// record per file in the order the system lists them. A look compares each folder with its
// block in place, so only the folders where something happened are decoded and written.
//
// The file is a header, then blocks: length (4 bytes), length of the folder's path (4),
// sha256 of what follows (32), the path, the records. A later block for a folder replaces
// the earlier one, and one without records removes it, so saving a small change adds a few
// kilobytes to the end. Only the holder of the log's lock may save.
type Index struct {
	// Lost says that there was a file, and that it was not an index or was damaged.
	Lost bool

	dirs  map[string]*block
	dirty map[string]bool
	key   []byte // the file is encrypted with it, if any
	nonce [16]byte
	file  string // where Open found it
	size  int64  // bytes in that file
	end   int64  // bytes of it that are whole blocks
	chain digest // of that file up to end
}

type block struct {
	rec  []byte
	seen bool // by the look that runs now
}

const (
	magic   = "omnilog index 3\n"
	headLen = 4 + 4 + 32
	maxFile = 1 << 30
	// A record: length of the name (4 bytes), mode (1), size, mtime, ctime and inode (8
	// each), content name (32), name.
	statLen = 4 + 1 + 4*8
	recLen  = statLen + 32
	bigFlag = 0x80
	unread  = 0x40 // the file could not be read: the hash is the one before, or zeros
	flags   = bigFlag | unread
)

var (
	le    = binary.LittleEndian
	modes = [...]string{"100644", "100755", "120000"}
)

// facts are what one stat says about a file.
type facts struct {
	size, mtime, ctime int64
	inode              uint64
	mode               uint8 // position in modes
}

// digest stands for all blocks of a file up to one: it covers their heads, which hold the
// sums of the rest.
type digest [32]byte

func (d digest) next(head []byte) digest {
	return sha256.Sum256(append(append(make([]byte, 0, 32+headLen), d[:]...), head...))
}

// Digest names the exact contents of the index file as they were read or saved, so that
// somebody who keeps it elsewhere can tell whether the file was changed. Bytes at the end
// that are not a whole block, which a crash leaves, do not count.
func (x *Index) Digest() string {
	if x.Lost {
		return "damaged"
	}
	return hex.EncodeToString(x.chain[:])
}

// Open reads the index at file. ok is false when there is none that can be used, which
// makes every file of the project count as new.
//
// With a key, the file is encrypted. The list has the project's true file names, and a name
// can hold a secret that must not lie beside the log.
func Open(file string, key ...byte) (x *Index, ok bool) {
	b, err := readIndex(file)
	var nonce [16]byte
	if err == nil && len(key) > 0 && len(b) > 0 {
		b = b[copy(nonce[:], b):]
		crypt(key, nonce, 0, b)
	}
	if err == nil && len(b) == 0 || err != nil && !gone(err) {
		x = &Index{Lost: true, dirs: map[string]*block{}, dirty: map[string]bool{}}
	} else {
		x = Load(b)
	}
	x.file, x.key, x.nonce = file, key, nonce
	return x, err == nil && !x.Lost
}

// New is an empty index for a file that Open could not use.
func New(key []byte) *Index {
	x := Load(nil)
	x.key = key
	return x
}

// crypt encrypts or decrypts b, which stands at this place of the file's text.
func crypt(key []byte, nonce [16]byte, at int64, b []byte) {
	c, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	iv := nonce
	for i, n := 15, uint64(at/16); n > 0 && i >= 0; i-- {
		n += uint64(iv[i])
		iv[i] = byte(n)
		n >>= 8
	}
	s := cipher.NewCTR(c, iv[:])
	var skip [16]byte
	s.XORKeyStream(skip[:at%16], skip[:at%16])
	s.XORKeyStream(b, b)
}

// front is how much stands in the file before the text.
func (x *Index) front() int64 {
	if len(x.key) > 0 {
		return 16
	}
	return 0
}

func readIndex(file string) ([]byte, error) {
	fi, err := os.Lstat(file)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxFile {
		return nil, errChanged
	}
	f, err := plain(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b := make([]byte, fi.Size())
	n, err := io.ReadFull(f, b)
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		err = nil
	}
	return b[:n], err
}

func Load(b []byte) *Index {
	x := &Index{dirs: map[string]*block{}, dirty: map[string]bool{}, size: int64(len(b))}
	if len(b) == 0 {
		return x
	}
	lost := func() *Index {
		return &Index{Lost: true, dirs: map[string]*block{}, dirty: map[string]bool{}}
	}
	if !bytes.HasPrefix(b, []byte(magic)) {
		return lost()
	}
	at := len(magic)
	var blocks [][]byte
	for at < len(b) {
		r := b[at:]
		if len(r) < headLen || int64(len(r)) < headLen+int64(le.Uint32(r)) {
			break // a save that was cut off: the log has nothing from that look either
		}
		n, d := int(le.Uint32(r)), int(le.Uint32(r[4:]))
		if d > n {
			return lost()
		}
		blocks = append(blocks, r[:headLen+n:headLen+n])
		x.chain = x.chain.next(r[:headLen])
		dir := string(r[headLen : headLen+d])
		if n > d {
			x.dirs[dir] = &block{rec: r[headLen+d : headLen+n : headLen+n]}
		} else {
			delete(x.dirs, dir)
		}
		at += headLen + n
	}
	x.end = int64(at)
	var bad atomic.Bool
	check := func(r []byte) {
		if sha256.Sum256(r[headLen:]) != digest(r[8:headLen]) || !whole(r[headLen+int(le.Uint32(r[4:])):]) {
			bad.Store(true)
		}
	}
	if len(b) < 512<<10 {
		for _, r := range blocks {
			check(r)
		}
	} else {
		const some = 16
		par((len(blocks)+some-1)/some, func(i int) {
			for _, r := range blocks[i*some : min(len(blocks), (i+1)*some)] {
				check(r)
			}
		})
	}
	if bad.Load() {
		return lost()
	}
	return x
}

// whole reports whether b is a row of complete records.
func whole(b []byte) bool {
	for len(b) > 0 {
		if len(b) < recLen || int64(len(b)) < recLen+int64(le.Uint32(b)) || int(b[4]&^flags) >= len(modes) {
			return false
		}
		b = b[recLen+int(le.Uint32(b)):]
	}
	return true
}

func (x *Index) add(out []byte, dir string, chain *digest) []byte {
	var rec []byte
	if s := x.dirs[dir]; s != nil {
		rec = s.rec
	}
	at := len(out)
	out = le.AppendUint32(out, uint32(len(dir)+len(rec)))
	out = le.AppendUint32(out, uint32(len(dir)))
	out = append(out, make([]byte, 32)...)
	out = append(append(out, dir...), rec...)
	sum := sha256.Sum256(out[at+headLen:])
	copy(out[at+8:], sum[:])
	*chain = chain.next(out[at : at+headLen])
	return out
}

func (x *Index) live() int {
	n := len(magic)
	for d, s := range x.dirs {
		n += headLen + len(d) + len(s.rec)
	}
	return n
}

// Bytes is the whole index, as Load reads it.
func (x *Index) Bytes() []byte {
	b, _ := x.bytes()
	return b
}

func (x *Index) bytes() ([]byte, digest) {
	var chain digest
	out := append(make([]byte, 0, x.live()), magic...)
	for d := range x.dirs {
		out = x.add(out, d, &chain)
	}
	return out, chain
}

// Save writes what changed since Open to the same file, or the whole index when the file
// is new, was damaged, or holds more replaced blocks than live ones. Before it writes, it
// calls note, if any, with the digests of the file as it is and as it will be: a crash
// leaves one of the two.
func (x *Index) Save(file string, note func(old, now string)) error {
	was := x.Digest()
	if note == nil {
		note = func(_, _ string) {}
	}
	if file == x.file && x.end > 0 {
		if len(x.dirty) == 0 {
			return nil
		}
		var add []byte
		chain := x.chain
		for d := range x.dirty {
			add = x.add(add, d, &chain)
		}
		if x.end+int64(len(add)) <= 2*int64(x.live())+64<<10 {
			note(was, hex.EncodeToString(chain[:]))
			if x.extend(add) == nil {
				x.end += int64(len(add))
				x.size, x.chain = x.end, chain
				clear(x.dirty)
				return nil
			}
		}
	}
	b, chain := x.bytes()
	note(was, hex.EncodeToString(chain[:]))
	n := int64(len(b))
	if len(x.key) > 0 {
		rand.Read(x.nonce[:])
		crypt(x.key, x.nonce, 0, b)
		b = append(x.nonce[:len(x.nonce):len(x.nonce)], b...)
	}
	if err := safe.Write(file, b); err != nil {
		return err
	}
	x.file, x.size, x.end, x.chain, x.Lost = file, n, n, chain, false
	clear(x.dirty)
	return nil
}

func (x *Index) extend(add []byte) error {
	f, err := os.OpenFile(x.file, os.O_WRONLY|noFollow, 0)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if len(x.key) > 0 {
		add = append([]byte(nil), add...)
		crypt(x.key, x.nonce, x.end, add)
	}
	if err == nil && (st.Size() != x.size+x.front() || !st.Mode().IsRegular()) {
		err = os.ErrInvalid // not the file that was read
	}
	if err == nil && x.size != x.end {
		err = f.Truncate(x.end + x.front())
	}
	if err == nil {
		_, err = f.WriteAt(add, x.end+x.front())
	}
	if e := f.Close(); err == nil {
		err = e
	}
	return err
}

// put replaces a folder's block; none means that the folder has no files any more.
func (x *Index) put(dir string, rec []byte) {
	x.dirty[dir] = true
	if len(rec) == 0 {
		delete(x.dirs, dir)
		return
	}
	x.dirs[dir] = &block{rec: rec}
}

// Tree lists every file of the index whose contents are known.
func (x *Index) Tree() Tree {
	n := 0
	for _, s := range x.dirs {
		n += len(s.rec) / (recLen + 12)
	}
	t := make(Tree, n)
	for d, s := range x.dirs {
		for _, e := range decode(d, s.rec) {
			if !e.Unread {
				t[e.Path] = e
			}
		}
	}
	return t
}

// Unread lists the files that are there and could not be read, and with a slash at the
// end, the folders.
func (x *Index) Unread() []string {
	var out []string
	for d, s := range x.dirs {
		for _, e := range decode(d, s.rec) {
			if e.Unread {
				out = append(out, e.Path)
			}
		}
	}
	sort.Strings(out)
	return out
}

// unchanged reports whether the folder that s holds is exactly the block, by name and stat.
func unchanged(rec []byte, s *scan) bool {
	for i := range s.items {
		k := &s.items[i]
		if k.kind == isDir {
			continue
		}
		if k.kind != isFile || len(rec) < recLen {
			return false
		}
		name := s.name(k)
		n := int(le.Uint32(rec))
		if n != len(name) || rec[4]&^bigFlag != k.mode || // never true of an unread one: each look tries it again

			int64(le.Uint64(rec[5:])) != k.size || int64(le.Uint64(rec[13:])) != k.mtime ||
			int64(le.Uint64(rec[21:])) != k.ctime || k.ctime == -1 || le.Uint64(rec[29:]) != k.inode ||
			!bytes.Equal(rec[recLen:recLen+n], name) {
			return false
		}
		rec = rec[recLen+n:]
	}
	return len(rec) == 0
}

func encode(es []Entry) []byte {
	n := 0
	for i := range es {
		n += recLen + len(es[i].Path)
	}
	out := make([]byte, 0, n)
	for i := range es {
		e := &es[i]
		var h [32]byte
		if e.Hash != "" || !e.Unread {
			if len(e.Hash) != 64 {
				continue
			}
			if _, err := hex.Decode(h[:], unsafe.Slice(unsafe.StringData(e.Hash), 64)); err != nil {
				continue
			}
		}
		name := e.Path[lastSlash(e.Path)+1:]
		out = le.AppendUint32(out, uint32(len(name)))
		m := byte(0)
		for int(m) < len(modes)-1 && modes[m] != e.Mode {
			m++
		}
		if e.Big {
			m |= bigFlag
		}
		if e.Unread {
			m |= unread
		}
		out = append(out, m)
		out = le.AppendUint64(out, uint64(e.Size))
		out = le.AppendUint64(out, uint64(e.Mtime))
		out = le.AppendUint64(out, uint64(e.Ctime))
		out = le.AppendUint64(out, e.Inode)
		out = append(append(out, h[:]...), name...)
	}
	return out
}

func lastSlash(p string) int {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' {
			return i
		}
	}
	return -1
}

// decode reads the records of a block that whole has checked.
func decode(dir string, rec []byte) []Entry {
	out := make([]Entry, 0, len(rec)/(recLen+8))
	for len(rec) > 0 {
		n := int(le.Uint32(rec))
		e := Entry{
			Path: join(dir, string(rec[recLen:recLen+n])), Mode: modes[rec[4]&^flags], Big: rec[4]&bigFlag != 0, Unread: rec[4]&unread != 0,
			Size: int64(le.Uint64(rec[5:])), Mtime: int64(le.Uint64(rec[13:])), Ctime: int64(le.Uint64(rec[21:])), Inode: le.Uint64(rec[29:]),
			Hash: hex.EncodeToString(rec[statLen:recLen]),
		}
		if e.Unread && e.Hash == noHash {
			e.Hash = ""
		}
		out = append(out, e)
		rec = rec[recLen+n:]
	}
	return out
}

var noHash = strings.Repeat("0", 64)

func join(dir, name string) string {
	if dir == "" && name == "" {
		return folderMark(dir)
	}
	if dir == "" {
		return name
	}
	return dir + "/" + name
}

// folderMark is the path of the record without a name, which stands for a folder that
// cannot be listed.
func folderMark(dir string) string {
	if dir == "" {
		return "./"
	}
	return dir + "/"
}

func isMark(p string) bool { return strings.HasSuffix(p, "/") }
