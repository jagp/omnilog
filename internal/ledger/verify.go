package ledger

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"sort"
)

// Problem is one reason not to trust the log. Line counts from 1; 0 means the whole log.
type Problem struct {
	Line int    `json:"line"`
	Kind string `json:"kind"`
	Text string `json:"text"`
}

// Point is a place in a log that somebody outside it vouches for.
type Point struct {
	Log   string `json:"log"`
	Seq   int64  `json:"seq"`
	Hash  string `json:"hash"`
	TS    string `json:"ts,omitempty"`
	Pub   string `json:"pub,omitempty"`
	At    string `json:"at,omitempty"` // which place on its machine the log has (a digest)
	Where string `json:"-"`
}

type Checks struct {
	Pub    string               // the signing key the reader trusts (base64url), if known
	Points []Point              // fingerprints kept outside the log
	At     string               // the place this log has; see Point.At
	Head   *Point               // where this machine last left the log
	Object func(h string) error // checks one stored file content; nil skips
	// Tree lists the contents that a stored file list names.
	Tree func(h string) []string
	// Elsewhere reports whether a log that stood here goes on at another place of this machine.
	Elsewhere func(log string) bool
	// Aside holds the names of older logs that stand beside this one, checked on their own.
	Aside map[string]bool
}

type Report struct {
	Log      string    `json:"log"`
	Pub      string    `json:"pub"`
	Records  int       `json:"records"`
	Last     Point     `json:"last"`
	Problems []Problem `json:"problems"`
	Notes    []string  `json:"notes"`
	// Anchored is the highest record an outside fingerprint confirms (-1: none).
	Anchored int64 `json:"anchored"`
	// Unconfirmed says why an outside fingerprint that should be there did not help.
	Unconfirmed string    `json:"unconfirmed,omitempty"`
	Parsed      []*Record `json:"-"`
}

func (r *Report) OK() bool { return len(r.Problems) == 0 }

// Verify reads a whole log and reports everything wrong with it.
func Verify(data []byte, c Checks) *Report {
	rep := &Report{Anchored: -1, Problems: []Problem{}, Notes: []string{}}
	bad := func(line int, kind, format string, a ...any) {
		rep.Problems = append(rep.Problems, Problem{line, kind, fmt.Sprintf(format, a...)})
	}
	if len(data) == 0 {
		bad(0, "missing", "the log is empty or missing")
	}
	var lines [][]byte
	cut := false // the last line has no end
	if len(data) > 0 {
		lines = bytes.Split(data, []byte("\n"))
		if len(lines[len(lines)-1]) == 0 {
			lines = lines[:len(lines)-1]
		} else {
			cut = true
		}
	}

	prev, next := Zero, int64(0)
	hashes := map[int64]string{}
	objects := map[string]int{}
	trees := map[string]bool{}
	var pub ed25519.PublicKey
	var torn [][]byte // lines in a row that are not records
	unsigned := 0
	for i, line := range lines {
		n := i + 1
		body, hash, sig, ok := Split(line)
		var r *Record
		if ok {
			r, ok = Parse(line)
		}
		if !ok {
			torn = append(torn, line)
			continue
		}
		if len(torn) > 0 {
			if all := bytes.Join(torn, []byte("\n")); r.Torn == sum(all) && Half(all, next) {
				rep.Notes = append(rep.Notes, fmt.Sprintf("line %d is a write that was interrupted; the next record vouches for it", n-1))
			} else {
				bad(n-len(torn), "unreadable", "%d line(s) here are not records", len(torn))
			}
			torn = nil
		} else if r.Torn != "" {
			bad(n, "deleted", "an interrupted write stood before this record and is gone")
		}
		if sum(body) != hash {
			bad(n, "edited", "record %d was changed after it was written", r.Seq)
		}
		if r.Seq != next || r.Prev != prev {
			switch {
			case r.Seq > next:
				bad(n, "deleted", "%d record(s) are missing before record %d", r.Seq-next, r.Seq)
			case r.Seq < next:
				bad(n, "moved", "record %d is out of order or repeated (expected %d)", r.Seq, next)
			default:
				bad(n, "chain", "record %d does not follow the record above it", r.Seq)
			}
		}
		if n == 1 && r.Seq == 0 {
			rep.Log, _ = r.Info["log"].(string)
			rep.Pub, _ = r.Info["pub"].(string)
			if k, err := base64.RawURLEncoding.DecodeString(rep.Pub); err == nil && len(k) == ed25519.PublicKeySize {
				pub = k
			}
			if r.Event != "log.open" {
				bad(n, "deleted", "the log does not begin with its opening record")
			}
			if c.Pub != "" && c.Pub != rep.Pub {
				bad(n, "signer", "the log was opened with a signing key that is not the trusted one")
			}
		}
		if g, _ := r.Info["gone"].(map[string]any); g != nil {
			name, _ := g["log"].(string)
			if c.Elsewhere == nil || !c.Elsewhere(name) {
				bad(n, "break", "omnilog noticed at record %d: the log that stood here is gone (%s, which had reached record %v). If its folder was moved, this clears once omnilog has run there", r.Seq, name, g["seq"])
			}
		}
		if r.Broke != nil {
			bad(n, "break", "omnilog noticed at record %d: %s (it had left the log at record %d)", r.Seq, r.Broke.Why, r.Broke.Seq)
		}
		switch {
		case sig == noSig:
			unsigned++
			if pub != nil {
				bad(n, "signature", "record %d is not signed", r.Seq)
			}
		case pub != nil:
			raw, err := base64.RawURLEncoding.Strict().DecodeString(sig)
			if err != nil || !ed25519.Verify(pub, signed(hash), raw) {
				bad(n, "signature", "record %d has a signature that is not from this log's key", r.Seq)
			}
		default:
			bad(n, "signature", "record %d is signed, but the log names no key", r.Seq)
		}
		if c.Object != nil {
			for _, h := range Objects(r) {
				if _, seen := objects[h]; !seen {
					objects[h] = n
				}
			}
			if t, _ := r.Info["tree"].(map[string]any); t != nil && c.Tree != nil {
				h, _ := t["$object"].(string)
				if !trees[h] {
					trees[h] = true
					for _, h := range c.Tree(h) {
						if _, seen := objects[h]; !seen && hexName(h) {
							objects[h] = n
						}
					}
				}
			}
		}
		hashes[r.Seq] = hash
		prev, next = hash, r.Seq+1
		rep.Parsed = append(rep.Parsed, r)
		rep.Last = Point{Log: rep.Log, Seq: r.Seq, Hash: hash, TS: r.TS, Pub: rep.Pub}
	}
	if len(torn) > 0 && c.Head != nil && prev == c.Head.Hash && Half(bytes.Join(torn, []byte("\n")), next) {
		// Every record that this machine knows of is there: a write was interrupted after them.
		rep.Notes = append(rep.Notes, fmt.Sprintf("line %d is a write that was interrupted; nothing before it is missing", len(lines)))
		cut = false
	} else if len(torn) > 0 {
		bad(len(lines)-len(torn)+1, "unreadable", "%d line(s) at the end are not records", len(torn))
	}
	if cut {
		bad(len(lines), "cut", "the last line was cut short: it has no line end")
	}
	rep.Records = len(rep.Parsed)
	if rep.Records > 0 && rep.Parsed[0].Seq != 0 {
		rep.Log, rep.Pub = "", ""
	}
	if unsigned > 0 && pub == nil {
		rep.Notes = append(rep.Notes, "the log is unsigned: this machine had no place to keep a key")
	}

	var hs []string
	for h := range objects {
		hs = append(hs, h)
	}
	sort.Strings(hs)
	for _, h := range hs {
		if err := c.Object(h); err != nil {
			bad(objects[h], "contents", "stored file contents %.12s: %v", h, err)
		}
	}

	if c.Head != nil {
		checkPoint(rep, bad, hashes, *c.Head, "this machine's own note of where the log ended")
	}
	gone := map[string]Point{}
	for _, p := range c.Points {
		if rep.Log != "" && p.Log != rep.Log {
			// Somebody else's log, or one that this log has replaced.
			if p.At != "" && p.At == c.At && !c.Aside[p.Log] && (c.Elsewhere == nil || !c.Elsewhere(p.Log)) && p.Seq >= gone[p.Log].Seq {
				gone[p.Log] = p
			}
			continue
		}
		where := p.Where
		if where == "" {
			where = "an outside fingerprint"
		}
		if checkPoint(rep, bad, hashes, p, where) && p.Seq > rep.Anchored {
			rep.Anchored = p.Seq
		}
	}
	if len(c.Points) > 0 && rep.Anchored < 0 && len(gone) == 0 && rep.Log != "" {
		rep.Unconfirmed = "the outside place has no fingerprint of this log yet"
	}
	for _, p := range gone {
		bad(0, "replaced", "an earlier log with at least %d records (%s, last seen %s) stood here; this one was put in its place", p.Seq+1, p.Log, p.TS)
	}
	sort.SliceStable(rep.Problems, func(a, b int) bool { return rep.Problems[a].Line < rep.Problems[b].Line })
	return rep
}

func checkPoint(rep *Report, bad func(int, string, string, ...any), hashes map[int64]string, p Point, where string) bool {
	if rep.Log != "" && p.Log != "" && p.Log != rep.Log {
		bad(0, "replaced", "%s is for another log (%s): this one was put in its place", where, p.Log)
		return false
	}
	h, ok := hashes[p.Seq]
	switch {
	case !ok:
		bad(0, "deleted", "%s has record %d, which this log does not", where, p.Seq)
	case h != p.Hash:
		bad(0, "rewritten", "%s has a different record %d", where, p.Seq)
	default:
		return true
	}
	return false
}

func hexName(h string) bool {
	for _, c := range h {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return len(h) == 64
}

// Objects lists the stored contents a record points to.
func Objects(r *Record) []string {
	var out []string
	add := func(h string) {
		if hexName(h) {
			out = append(out, h)
		}
	}
	for _, f := range r.Files {
		if !f.Unstored {
			add(f.After)
			add(f.Before)
		}
	}
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			if h, ok := t["$object"].(string); ok {
				add(h)
			}
			for _, x := range t {
				walk(x)
			}
		case []any:
			for _, x := range t {
				walk(x)
			}
		}
	}
	walk(r.Input)
	walk(r.Result)
	if r.Info != nil {
		walk(map[string]any(r.Info))
	}
	return out
}
