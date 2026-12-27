package ledger

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"io"
	"os"
	"time"
)

// Writer appends to one log. The caller holds the log's lock for its whole life.
type Writer struct {
	Path string
	Key  ed25519.PrivateKey
	Pub  string
	App  string
	Head *Point // where this machine last left the log
	Last Point  // where it is now

	f    *os.File
	torn []byte
	open bool // the log exists and has a readable last record
}

// Tail returns a log's last complete record line and any torn bytes after it.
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
		whole := bytes.TrimSuffix(b, []byte("\n"))
		cut := bytes.LastIndexByte(whole, '\n')
		if cut < 0 && n < size {
			continue
		}
		last := whole[cut+1:]
		if _, ok := Parse(last); ok {
			return last, nil, nil
		}
		// The last line is not a record: a write that was cut off. Look one line up.
		if cut < 0 {
			return nil, last, nil
		}
		up := whole[:cut]
		c2 := bytes.LastIndexByte(up, '\n')
		if c2 < 0 && n < size {
			continue
		}
		if _, ok := Parse(up[c2+1:]); ok {
			return up[c2+1:], last, nil
		}
		return nil, last, nil
	}
}

// Begin opens the log, starting a new one when there is none.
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
	if line != nil {
		r, _ := Parse(line)
		w.open = true
		w.Last = Point{Seq: r.Seq, Hash: r.Hash}
		if w.Head != nil {
			w.Last.Log = w.Head.Log
		}
		switch {
		case w.Head == nil:
			return w.id()
		case w.Head.Seq != r.Seq || w.Head.Hash != r.Hash:
			if w.Last.Log = ""; w.id() != nil {
				return nil
			}
			// One record ahead is a hook that died between its two writes, not tampering.
			if r.Seq == w.Head.Seq+1 && r.Prev == w.Head.Hash && w.Last.Log == w.Head.Log {
				return nil
			}
			why := "the last record is not the one it wrote"
			if r.Seq < w.Head.Seq {
				why = "records at the end were removed"
			}
			if w.Last.Log != w.Head.Log {
				why = "a different log was put in this one's place"
			}
			return w.Append(&Record{Event: "log.break", Broke: &Break{Why: why, Log: w.Head.Log, Seq: w.Head.Seq, Hash: w.Head.Hash}})
		}
		return nil
	}
	b := make([]byte, 8)
	rand.Read(b)
	w.Last = Point{Log: hex.EncodeToString(b), Seq: -1, Hash: Zero}
	r := &Record{Event: "log.open", Info: map[string]any{"log": w.Last.Log, "pub": w.Pub, "app": w.App}}
	if w.Head != nil {
		r.Broke = &Break{Why: "the log that stood here is gone", Log: w.Head.Log, Seq: w.Head.Seq, Hash: w.Head.Hash}
	}
	return w.Append(r)
}

// id reads the log's name from its first record.
func (w *Writer) id() error {
	b := make([]byte, 4096)
	n, err := w.f.ReadAt(b, 0)
	if n == 0 {
		return err
	}
	line, _, _ := bytes.Cut(b[:n], []byte("\n"))
	if r, ok := Parse(line); ok {
		w.Last.Log, _ = r.Info["log"].(string)
	}
	return nil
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
