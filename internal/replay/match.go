package replay

import (
	"bytes"
	"github.com/jagp/omnilog/internal/lazy"
	"strconv"
	"strings"

	"github.com/jagp/omnilog/internal/redact"
)

var placeholder = lazy.Re(`\[\[omnilog:([a-z0-9_-]+):([0-9a-f]{12})\]\]`)

// secrets holds what stands in for each removed secret while a session runs again.
//
// A secret the log removed is not needed to replay: every place that held it gets the same
// stand-in, so a command that copies, compares or writes it behaves as before. Where the
// replay itself makes the value again (a digest that looked like a key, say), the real one
// is recognised by its fingerprint and used from then on.
type secrets struct {
	mask  []byte
	value map[string]string // id -> the value in this replay
	form  map[string]string // id -> what the value looks like, "prefix|class|length"
	loose int               // placeholders matched by position only
	guess map[string]bool   // ids whose value was taken by position, not by fingerprint
	trust bool              // take values by position too
}

// formed makes a stand-in with the recorded form.
func formed(form, id string) string {
	f := strings.Split(form, "|")
	if len(f) != 3 {
		return ""
	}
	n, _ := strconv.Atoi(f[2])
	n -= len(f[0])
	if n < len(id) || n > 4096 {
		return ""
	}
	fill := id
	switch f[1] {
	case "hex":
	case "HEX":
		fill = strings.ToUpper(id)
	case "digit":
		fill = strings.Map(func(c rune) rune {
			if c >= 'a' {
				return c - 'a' + '1'
			}
			return c
		}, id)
	case "lower":
		fill += "standin"
	case "upper":
		fill = strings.ToUpper(id + "standin")
	default:
		fill += "StandIn"
	}
	return f[0] + strings.Repeat(fill, n/len(fill)+1)[:n]
}

// looks are the forms that scripts test for: a command that masks or checks tokens must
// treat the stand-in as it treated the real one.
var looks = map[string]string{
	"github-token": "ghp_", "gitlab-token": "glpat-", "slack-token": "xoxb-", "stripe-key": "sk_test_", "anthropic-key": "sk-ant-api03-",
	"openai-key": "sk-proj-", "ai-api-key": "sk-", "google-api-key": "AIzaSy", "npm-token": "npm_", "pypi-token": "pypi-",
	"huggingface-token": "hf_", "webhook-secret": "whsec_", "sendgrid-key": "SG.", "digitalocean-token": "dop_v1_", "docker-token": "dckr_pat_",
	"vault-token": "hvs.", "groq-key": "gsk_", "aws-bedrock-key": "ABSK",
}

func standIn(kind, id string) string {
	switch kind {
	case "aws-key-id":
		return "AKIA" + strings.ToUpper(id) + "OMNI"
	case "jwt":
		return "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJvbW5pbG9nIn0.omnilogStandIn" + id
	}
	if p, ok := looks[kind]; ok {
		return p + "omnilogStandIn" + id + id[:10]
	}
	return "omnilogStandIn" + id
}

func (s *secrets) of(kind, id string) string {
	if v, ok := s.value[id]; ok {
		return v
	}
	if v := formed(s.form[id], id); v != "" {
		return v
	}
	return standIn(kind, id)
}

var word = lazy.Re(`[^\s"'` + "`" + `,;]{6,}`)

var inURL = lazy.Re(`://[^:/\s]*:([^@\s]+)@`)

// learn takes the real values from a text that somebody has at hand, such as a .env file.
// Only a value whose fingerprint is in the record is ever used.
func (s *secrets) learn(text []byte) {
	if s.mask == nil {
		return
	}
	add := func(v string) { s.value[redact.ID(s.mask, v)] = v }
	for _, l := range strings.Split(string(text), "\n") {
		l = strings.TrimSpace(l)
		add(l)
		for _, sep := range []string{"=", ":"} {
			if _, v, ok := strings.Cut(l, sep); ok {
				v = strings.TrimSpace(v)
				add(v)
				add(strings.Trim(v, `"'`))
			}
		}
		for _, w := range word().FindAllString(l, 100) {
			add(w)
		}
		for _, m := range inURL().FindAllStringSubmatch(l, 10) {
			add(m[1])
		}
	}
}

// fill puts values where the placeholders are.
func (s *secrets) fill(b []byte) []byte {
	if !bytes.Contains(b, []byte("[[omnilog:")) {
		return b
	}
	return placeholder().ReplaceAllFunc(b, func(m []byte) []byte {
		x := placeholder().FindSubmatch(m)
		return []byte(s.of(string(x[1]), string(x[2])))
	})
}

func (s *secrets) text(t string) string { return string(s.fill([]byte(t))) }

// same reports whether got is what the log recorded as want (contents with placeholders).
// Everything outside a placeholder must be equal byte for byte. At a placeholder, got must
// hold this replay's stand-in or a value with the recorded fingerprint.
func (s *secrets) same(want, got []byte) bool {
	ms := placeholder().FindAllSubmatchIndex(want, -1)
	if len(ms) == 0 {
		return bytes.Equal(want, got)
	}
	guess := map[string]bool{}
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
			v = s.of(string(want[m[2]:m[3]]), id)
		}
		if bytes.HasPrefix(got[pos:], []byte(v)) && follows(got[pos+len(v):], next, i+1 == len(ms)) {
			pos += len(v)
			if s.guess[id] {
				loose++
			}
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
			if s.trust {
				found[id], guess[id] = string(got[pos:pos+hit]), true
			}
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
		if delete(s.guess, id); guess[id] {
			if s.guess == nil {
				s.guess = map[string]bool{}
			}
			s.guess[id] = true
		}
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
