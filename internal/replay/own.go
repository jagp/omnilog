package replay

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jagp/omnilog/internal/ledger"
)

// ownFolder shows omnilog's own folder to the commands as it was when each of them ran: a
// command such as `find . -type f` lists it too. Names and the log itself are as they
// were; the few small files that omnilog writes anew each time have today's contents.
type ownFolder struct {
	from, to string
	files    []ownFile
	log      []byte
	written  int
}

type ownFile struct {
	name string
	at   time.Time
	line int // where the log first names it, or -1
	done bool
}

func openOwn(log, to string) *ownFolder {
	b, err := os.ReadFile(log)
	if err != nil {
		return nil
	}
	o := &ownFolder{from: filepath.Dir(log), to: to, log: b}
	filepath.WalkDir(o.from, func(f string, d os.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		name, _ := filepath.Rel(o.from, f)
		fi, err := d.Info()
		if err != nil || f == log || name == ".gitignore" {
			return nil
		}
		at := fi.ModTime()
		switch top, _, _ := strings.Cut(filepath.ToSlash(name), "/"); {
		case top == "objects", strings.HasPrefix(name, "session-"), strings.HasPrefix(name, "shell-"), name == "off":
		default:
			at = time.Time{} // written again and again: there from the start
		}
		line := -1
		if h := filepath.Base(filepath.Dir(name)) + filepath.Base(name); len(h) == 64 {
			line = bytes.Index(b, []byte(h))
		}
		o.files = append(o.files, ownFile{name: name, at: at, line: line})
		return nil
	})
	return o
}

// show brings the folder to the moment at which a command began.
func (o *ownFolder) show(start *ledger.Record) {
	if o == nil {
		return
	}
	upTo := o.written
	if k := bytes.Index(o.log, []byte(`"hash":"`+start.Hash+`"`)); k >= 0 && start.Hash != "" {
		if nl := bytes.IndexByte(o.log[k:], '\n'); nl >= 0 {
			upTo = max(upTo, k+nl+1)
		}
	}
	// A record's time is noted in whole milliseconds, after what it names was stored.
	at := when(start).Add(time.Millisecond)
	for i := range o.files {
		f := &o.files[i]
		if f.done || f.line >= upTo || f.line < 0 && f.at.After(at) {
			continue
		}
		f.done = true
		copyFile(filepath.Join(o.from, f.name), filepath.Join(o.to, f.name))
	}
	if upTo > o.written {
		if h, err := os.OpenFile(filepath.Join(o.to, "log.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
			h.Write(o.log[o.written:upTo])
			h.Close()
			o.written = upTo
		}
	}
}

func copyFile(from, to string) {
	in, err := os.Open(from)
	if err != nil {
		return
	}
	defer in.Close()
	os.MkdirAll(filepath.Dir(to), 0o700)
	out, err := os.OpenFile(to, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer out.Close()
	io.Copy(out, in)
}
