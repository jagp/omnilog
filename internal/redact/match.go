package redact

import (
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strings"
)

// matcher finds any of many strings in one pass: a hash of four bytes selects the few
// patterns worth comparing.
type matcher struct {
	heads []int32 // index+1 into pats
	bits  uint
	pats  []pattern
}

type pattern struct {
	s, id string
	next  int32
	edge  bool // needs a non-alphanumeric neighbour on both sides
	run   bool // extend the match over the whole base64 run around it
}

const maxPatterns = 60000

func (m *matcher) add(v, id string) {
	m.insert(pattern{s: v, id: id, edge: len(v) < 12})
	if len(v) > 8192 || len(m.pats) > maxPatterns {
		return
	}
	seen := map[string]bool{v: true}
	put := func(s string, edge, run bool) {
		if len(s) >= 6 && !seen[s] {
			seen[s] = true
			m.insert(pattern{s: s, id: id, edge: edge, run: run})
		}
	}
	buf := make([]byte, len(v)+2)
	for k := 0; k < 3; k++ {
		copy(buf[k:], v)
		std := base64.RawStdEncoding.EncodeToString(buf[:k+len(v)])
		std = std[(8*k+5)/6 : 8*(k+len(v))/6] // only what depends on v alone
		if len(std) >= 7 {
			put(std, false, true)
			if strings.ContainsAny(std, "+/") {
				put(strings.NewReplacer("+", "-", "/", "_").Replace(std), false, true)
			}
		}
	}
	h := hex.EncodeToString([]byte(v))
	put(h, false, false)
	put(strings.ToUpper(h), false, false)
	r := []byte(v)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	if len(v) >= 8 {
		put(string(r), true, false)
	}
	plain := true
	for i := 0; i < len(v) && plain; i++ {
		plain = class[v[i]]&cAlnum != 0 || v[i] == '-' || v[i] == '_' || v[i] == '.'
	}
	if plain {
		return
	}
	q := url.QueryEscape(v)
	put(q, false, false)
	put(strings.ReplaceAll(q, "+", "%20"), false, false)
	put(url.PathEscape(v), false, false)
	put(lowerPercent(q), false, false)
	j := jsonEscape(v, "")
	put(j, false, false)
	put(jsonEscape(v, "<>&"), false, false)
	put(jsonEscape(v, "<>&'"), false, false)
	put(jsonEscape(j, ""), false, false) // JSON inside JSON
	put(jsonEscape(jsonEscape(v, "<>&"), ""), false, false)
	put(strings.ReplaceAll(v, "'", `'\''`), false, false)
	put(shellEscape(v, "\"\\$`!"), false, false)
	put(shellEscape(v, "\"\\$`! '&;|<>()*?#~[]{}"), false, false)
	put(strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;").Replace(v), false, false)
	put(strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(v), false, false)
}

func lowerPercent(s string) string {
	b := []byte(s)
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' {
			b[i+1] |= 0x20 & (b[i+1] >> 1)
			b[i+2] |= 0x20 & (b[i+2] >> 1)
		}
	}
	return string(b)
}

func shellEscape(v, set string) string {
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		if strings.IndexByte(set, v[i]) >= 0 {
			b.WriteByte('\\')
		}
		b.WriteByte(v[i])
	}
	return b.String()
}

func jsonEscape(v, html string) string {
	const hx = "0123456789abcdef"
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c == '\n':
			b.WriteString(`\n`)
		case c == '\r':
			b.WriteString(`\r`)
		case c == '\t':
			b.WriteString(`\t`)
		case c < 0x20 || strings.IndexByte(html, c) >= 0:
			b.WriteString(`\u00`)
			b.WriteByte(hx[c>>4])
			b.WriteByte(hx[c&15])
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func hash4(u uint32, bits uint) uint32 { return u * 0x9E3779B1 >> (32 - bits) }

func load4(s string) uint32 {
	_ = s[3]
	return uint32(s[0]) | uint32(s[1])<<8 | uint32(s[2])<<16 | uint32(s[3])<<24
}

func (m *matcher) insert(p pattern) {
	if 4*len(m.pats) >= len(m.heads) {
		if m.bits == 0 {
			m.bits = 11
		} else {
			m.bits += 2
		}
		m.heads = make([]int32, 1<<m.bits)
		for i := range m.pats {
			h := hash4(load4(m.pats[i].s), m.bits)
			m.pats[i].next = m.heads[h]
			m.heads[h] = int32(i + 1)
		}
	}
	h := hash4(load4(p.s), m.bits)
	p.next = m.heads[h]
	m.pats = append(m.pats, p)
	m.heads[h] = int32(len(m.pats))
}

func (m *matcher) find(s string, sp []span) []span {
	if len(s) < 6 {
		return sp
	}
	u := load4(s) << 8
	bits, heads := m.bits, m.heads
	skip := 0
	for i := 0; i+4 <= len(s); i++ {
		u = u>>8 | uint32(s[i+3])<<24
		if i == 0 {
			u = load4(s)
		}
		p := heads[hash4(u, bits)]
		if p == 0 || i < skip {
			continue
		}
		best := -1
		for ; p != 0; p = m.pats[p-1].next {
			q := &m.pats[p-1]
			n := len(q.s)
			if i+n > len(s) || s[i+n-1] != q.s[n-1] || s[i+n/2] != q.s[n/2] || s[i:i+n] != q.s {
				continue
			}
			if q.edge && (i > 0 && isAlnum(s[i-1]) && isAlnum(q.s[0]) && !escaped(s, i-1) ||
				i+n < len(s) && isAlnum(s[i+n]) && isAlnum(q.s[n-1])) {
				continue
			}
			if best < 0 || n > len(m.pats[best].s) {
				best = int(p - 1)
			}
		}
		if best < 0 {
			continue
		}
		q := &m.pats[best]
		a, b := i, i+len(q.s)
		if q.run {
			for b < len(s) && class[s[b]]&cTok != 0 {
				b++
			}
			for b < len(s) && s[b] == '=' {
				b++
			}
			for a > skip && class[s[a-1]]&cTok != 0 {
				a--
			}
		}
		sp = append(sp, span{s: a, e: b, id: q.id, kind: "secret"})
		skip = b
	}
	return sp
}

// escaped reports whether s[i] is the letter of an escape such as \n.
func escaped(s string, i int) bool {
	return i > 0 && s[i-1] == '\\' && strings.IndexByte("nrt", s[i]) >= 0
}

// hashSpans looks for values whose fingerprint an earlier action recorded. Only whole
// tokens can be recognised that way.
func (r *Redactor) hashSpans(s string, fn func(a, b int, kind string)) {
	big := false
	try := func(a, b int) bool {
		if b-a < 6 || b-a > 512 {
			return false
		}
		t := s[a:b]
		if big && letters(t) {
			return false
		}
		h := uint64(14695981039346656037)
		for i := 0; i < len(t); i++ {
			h = (h ^ uint64(t[i])) * 1099511628211
		}
		h ^= h >> 29
		slot := &r.neg[h&uint64(len(r.neg)-1)]
		if slot.Load() == h {
			return false
		}
		id := r.id(t)
		kind, ok := r.hashes[id]
		if !ok {
			slot.Store(h)
			return false
		}
		r.learn(t, kind)
		fn(a, b, kind)
		return true
	}
	n := len(s)
	big = n > 32<<10 // in long texts, plain words are not worth their time
	for i := 0; i < n; {
		if class[s[i]]&cBreak != 0 {
			i++
			continue
		}
		j := i
		inner := false // has punctuation that may separate a value from its surroundings
		for j < n && class[s[j]]&cBreak == 0 {
			if class[s[j]]&cIdent == 0 {
				inner = true
			}
			j++
		}
		a, b := i, j
		i = j
		if j-a < 6 || try(a, b) || !inner {
			continue
		}
		if j-a > 4096 {
			a = j // too long to be worth taking apart in every way
		}
		// Without the punctuation around it, then each part of it.
		x, y := a, b
		for x < y && strings.IndexByte("([{<,;:", s[x]) >= 0 {
			x++
		}
		for y > x && strings.IndexByte(".,;:)]}>!?", s[y-1]) >= 0 {
			y--
		}
		if (x != a || y != b) && try(x, y) {
			continue
		}
		parts := func(seps string) {
			for p := x; p < y; {
				q := p
				for q < y && strings.IndexByte(seps, s[q]) < 0 {
					q++
				}
				if q-p < y-x {
					try(p, q)
				}
				if q < y && s[q] == '=' {
					try(q+1, y)
				}
				p = q + 1
			}
		}
		parts("=&?;,|")
		parts("=:/@&?;,|#()<>[]{}")
		parts("=:/@&?;,|#()<>[]{}.+%$!*~^\\")
	}
}
