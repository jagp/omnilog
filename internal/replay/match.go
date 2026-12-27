package replay

import (
	"bytes"
	"regexp"

	"github.com/jagp/omnilog/internal/redact"
)

var placeholder = regexp.MustCompile(`\[\[omnilog:([a-z0-9_-]+):([0-9a-f]{12})\]\]`)

// secrets holds what stands in for each removed secret while a session runs again.
//
// A secret the log removed is not needed to replay: every place that held it gets the same
// stand-in, so a command that copies, compares or writes it behaves as before. Where the
// replay itself makes the value again (a digest that looked like a key, say), the real one
// is recognised by its fingerprint and used from then on.
type secrets struct {
	mask  []byte
	value map[string]string // id -> the value in this replay
	loose int               // placeholders matched by position only
}

func standIn(id string) string { return "omnilogStandIn" + id }

func (s *secrets) of(id string) string {
	if v, ok := s.value[id]; ok {
		return v
	}
	return standIn(id)
}

// fill puts values where the placeholders are.
func (s *secrets) fill(b []byte) []byte {
	if !bytes.Contains(b, []byte("[[omnilog:")) {
		return b
	}
	return placeholder.ReplaceAllFunc(b, func(m []byte) []byte {
		return []byte(s.of(string(placeholder.FindSubmatch(m)[2])))
	})
}

func (s *secrets) text(t string) string { return string(s.fill([]byte(t))) }

// same reports whether got is what the log recorded as want (contents with placeholders).
// Everything outside a placeholder must be equal byte for byte. At a placeholder, got must
// hold this replay's stand-in or a value with the recorded fingerprint.
func (s *secrets) same(want, got []byte) bool {
	ms := placeholder.FindAllSubmatchIndex(want, -1)
	if len(ms) == 0 {
		return bytes.Equal(want, got)
	}
	found := map[string]string{}
	loose, at, pos := 0, 0, 0
	for i, m := range ms {
		lit := want[at:m[0]]
		if !bytes.HasPrefix(got[pos:], lit) {
			return false
		}
		pos += len(lit)
		at = m[1]
		id := string(want[m[4]:m[5]])
		end := len(want)
		if i+1 < len(ms) {
			end = ms[i+1][0]
		}
		next := want[at:end]
		v, ok := found[id]
		if !ok {
			v = s.of(id)
		}
		if bytes.HasPrefix(got[pos:], []byte(v)) && follows(got[pos+len(v):], next, i+1 == len(ms)) {
			pos += len(v)
			continue
		}
		// Try each place where the text after the placeholder could begin.
		hit, first := -1, -1
		for n := 1; n <= len(got)-pos && n <= 1<<16; n++ {
			if !follows(got[pos+n:], next, i+1 == len(ms)) {
				continue
			}
			if first < 0 {
				first = n
			}
			if s.mask != nil && redact.ID(s.mask, string(got[pos:pos+n])) == id {
				hit = n
				break
			}
			if n > 4096 && len(next) == 0 {
				break
			}
		}
		if hit < 0 {
			if first < 0 {
				return false
			}
			hit = first
			loose++
		} else {
			found[id] = string(got[pos : pos+hit])
		}
		pos += hit
	}
	if !bytes.Equal(want[at:], got[pos:]) {
		return false
	}
	for id, v := range found {
		s.value[id] = v
	}
	s.loose += loose
	return true
}

func follows(rest, next []byte, last bool) bool {
	if last {
		return bytes.Equal(rest, next)
	}
	return bytes.HasPrefix(rest, next)
}
