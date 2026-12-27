package ledger

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"time"
)

// Writer appends to one log. The caller holds the log's lock for its whole life.
type Writer struct {
	Path string
	Key  ed25519.PrivateKey
	Pub  string
	App  string
	Head *Point // the log this machine left at this place, and where it ended
	Last Point  // where it is now
	// Find looks up this machine's note of a log by the log's name. path is where the log
	// stood then, or "" for this very place.
	Find func(log string) (p *Point, path string)
	// Name remembers where this log stands, when it is made or found somewhere else.
	Name func(log string)

	f    *os.File
	torn []byte
}

// Tail returns a log's last readable record and the bytes after it that are not records.
func Tail(f *os.File) (line, torn []byte, err error) {
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil || size == 0 {
		return nil, nil, err
	}
	for n := int64(64 << 10); ; n *= 8 {
		n = min(n, size)
		b := make([]byte, n)
		if _, err := f.ReadAt(b, size-n); err != nil && err != io.EOF {
			return nil, nil, err
		}
		rest := bytes.TrimSuffix(b, []byte("\n"))
		end := len(rest)
		for {
			cut := bytes.LastIndexByte(rest[:end], '\n')
			if cut < 0 && n < size {
				break // the line begins further up: read more
			}
			if _, ok := Parse(rest[cut+1 : end]); ok {
				if end < len(rest) {
					torn = rest[end+1:]
				}
				return rest[cut+1 : end], torn, nil
			}
			if cut < 0 {
				return nil, rest, nil
			}
			end = cut
		}
	}
}

// Begin opens the log, starting a new one when there is none, and compares its end with
// where this machine left it.
func (w *Writer) Begin() error {
	f, err := os.OpenFile(w.Path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	w.f = f
	line, torn, err := Tail(f)
	if err != nil {
		return err
	}
	w.torn = torn
	if line == nil {
		return w.start(nil)
	}
	r, _ := Parse(line)
	w.Last = Point{Seq: r.Seq, Hash: r.Hash}
	pub, err := w.id()
	if err != nil {
		return err
	}
	if w.Pub != "" && pub != w.Pub {
		// Another machine's log, or this one's key is gone. Its records cannot be carried on
		// in this key's name.
		return w.renew(false)
	}
	own, from := w.Head, ""
	if own != nil && own.Log != w.Last.Log {
		own = nil
	}
	if w.Find != nil {
		own, from = w.Find(w.Last.Log)
	}
	if from != "" && FirstName(from) == w.Last.Log && Holds(from, w.Last.Hash) {
		return w.renew(true) // a copy: the other one is still there and goes its own way
	}
	why := ""
	switch {
	case !Half(w.torn, w.Last.Seq+1) && w.torn != nil:
		why = "it ended in a line that omnilog did not write"
	case own == nil:
		why = "this machine has no note of where it had left this log"
	case own.Seq == w.Last.Seq && own.Hash == w.Last.Hash:
	case w.Last.Seq > own.Seq && w.follows(*own):
		// a hook that died after writing records and before its note, not tampering
	case w.Last.Seq < own.Seq:
		why = "records at the end were removed"
	default:
		why = "the last record is not the one it wrote"
	}
	if why != "" {
		br := &Break{Why: why, Log: w.Last.Log, Seq: w.Last.Seq}
		if own != nil {
			br.Seq, br.Hash = own.Seq, own.Hash
		}
		w.name()
		return w.Append(&Record{Event: "log.break", Broke: br, Info: w.gone()})
	}
	if from != "" || w.Head != nil && w.Head.Log != w.Last.Log {
		w.name()
		return w.Append(&Record{Event: "log.moved", Info: w.gone()})
	}
	return nil
}

// gone names the log that this machine had left at this place, when it is not this one.
// Whether that one was moved or removed shows only later: verify looks for it.
func (w *Writer) gone() map[string]any {
	if w.Head == nil || w.Head.Log == w.Last.Log {
		return nil
	}
	return map[string]any{"gone": map[string]any{"log": w.Head.Log, "seq": w.Head.Seq, "hash": w.Head.Hash}}
}

// renew puts the log aside whole and starts another that names it.
func (w *Writer) renew(copied bool) (err error) {
	old := w.Last
	w.f.Close()
	aside := filepath.Join(filepath.Dir(w.Path), "log-"+old.Log+".jsonl")
	if _, err := os.Lstat(aside); err == nil || !Name(old.Log) {
		aside = filepath.Join(filepath.Dir(w.Path), "log-"+sum([]byte(old.Hash))[:16]+".jsonl")
	}
	if err := os.Rename(w.Path, aside); err != nil {
		return err
	}
	if w.f, err = os.OpenFile(w.Path, os.O_CREATE|os.O_EXCL|os.O_RDWR|os.O_APPEND, 0o600); err != nil {
		return err
	}
	w.torn = nil
	after := map[string]any{"file": filepath.Base(aside), "log": old.Log, "seq": old.Seq, "hash": old.Hash}
	if copied {
		after["copied"] = true
	}
	return w.start(after)
}

// follows reports whether everything after the record h is this machine's own work.
func (w *Writer) follows(h Point) bool {
	b, err := os.ReadFile(w.Path)
	if err != nil || w.Key == nil {
		return false
	}
	at := bytes.LastIndex(b, []byte(hashKey+h.Hash+sigKey))
	if at < 0 {
		return false
	}
	_, rest, _ := bytes.Cut(b[at:], []byte("\n"))
	pub := w.Key.Public().(ed25519.PublicKey)
	for _, line := range bytes.Split(bytes.TrimSuffix(rest, []byte("\n")), []byte("\n")) {
		body, hash, sig, ok := Split(line)
		if !ok {
			continue // a torn line, judged on its own
		}
		r, ok := Parse(line)
		raw, err := base64.RawURLEncoding.Strict().DecodeString(sig)
		if !ok || err != nil || sum(body) != hash || r.Prev != h.Hash || r.Seq != h.Seq+1 || !ed25519.Verify(pub, signed(hash), raw) {
			return false
		}
		h.Seq, h.Hash = r.Seq, r.Hash
	}
	return h.Hash == w.Last.Hash
}

// Holds reports whether the log at path has the record with this hash.
func Holds(path, hash string) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return bytes.Contains(b, []byte(hashKey+hash+sigKey))
}

// FirstName is the name of the log at path, or "".
func FirstName(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	w := Writer{f: f}
	w.id()
	return w.Last.Log
}

// Name reports whether s is a log's name.
func Name(s string) bool {
	if len(s) != 16 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func (w *Writer) start(after map[string]any) error {
	b := make([]byte, 8)
	rand.Read(b)
	w.Last = Point{Log: hex.EncodeToString(b), Seq: -1, Hash: Zero}
	r := &Record{Event: "log.open", Info: map[string]any{"log": w.Last.Log, "pub": w.Pub, "app": w.App}}
	if after != nil {
		r.Info["after"] = after
	}
	if w.Head != nil && (after == nil || after["copied"] != true || after["log"] != w.Head.Log) {
		// This holds for a log of the same name too: what was put aside is signed by another
		// key, so it is not the one that this machine had left here.
		r.Info["gone"] = map[string]any{"log": w.Head.Log, "seq": w.Head.Seq, "hash": w.Head.Hash}
	}
	w.name()
	return w.Append(r)
}

func (w *Writer) name() {
	if w.Name != nil {
		w.Name(w.Last.Log)
	}
}

// id reads the log's name and key from its first record.
func (w *Writer) id() (pub string, err error) {
	b := make([]byte, 4096)
	n, err := w.f.ReadAt(b, 0)
	if n == 0 {
		return "", err
	}
	line, _, _ := bytes.Cut(b[:n], []byte("\n"))
	if r, ok := Parse(line); ok {
		w.Last.Log, _ = r.Info["log"].(string)
		pub, _ = r.Info["pub"].(string)
	}
	return pub, nil
}

func (w *Writer) Append(r *Record) error {
	r.V, r.Seq, r.Prev = Version, w.Last.Seq+1, w.Last.Hash
	if r.TS == "" {
		r.TS = time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	}
	var lead []byte
	if w.torn != nil {
		r.Torn = sum(w.torn)
		if st, err := w.f.Stat(); err == nil && st.Size() > 0 {
			var c [1]byte
			w.f.ReadAt(c[:], st.Size()-1)
			if c[0] != '\n' {
				lead = []byte("\n")
			}
		}
	}
	line, err := Encode(r, w.Key)
	if err != nil {
		return err
	}
	if _, err = w.f.Write(append(append(lead, line...), '\n')); err != nil {
		return err
	}
	w.torn = nil
	w.Last.Seq, w.Last.Hash, w.Last.TS, w.Last.Pub = r.Seq, r.Hash, r.TS, w.Pub
	return nil
}

func (w *Writer) Close() { w.f.Close() }
