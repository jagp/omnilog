package redact

import (
	"sort"
	"strings"
)

// safeText is a text of Options.Safe, taken apart at its slashes.
type safeText struct {
	parts  []string // "" at the front stands for a leading slash
	needle int      // the longest part, which is searched for
	drive  bool     // parts[0] is a drive letter and colon
	short  bool     // needs a boundary in front
}

func addSafe(l []safeText, s string) []safeText {
	s = strings.TrimRight(s, `/\`)
	if len(s) < 4 {
		return l
	}
	t := safeText{short: len(s) < 12}
	for p := 0; p <= len(s); {
		q := p
		for q < len(s) && s[q] != '/' && s[q] != '\\' {
			q++
		}
		if q > p || p == 0 {
			t.parts = append(t.parts, s[p:q])
		}
		p = q + 1
	}
	t.drive = len(t.parts[0]) == 2 && t.parts[0][1] == ':'
	for i, p := range t.parts {
		if len(p) > len(t.parts[t.needle]) {
			t.needle = i
		}
	}
	if t.parts[t.needle] == "" {
		return l
	}
	return append(l, t)
}

// at matches t with its needle at s[k:].
func (t *safeText) at(s string, k int) (from, to int, ok bool) {
	slash := func(c byte) bool { return c == '/' || c == '\\' }
	b := k + len(t.parts[t.needle])
	for _, p := range t.parts[t.needle+1:] {
		q := b
		for q < len(s) && q-b < 4 && slash(s[q]) {
			q++
		}
		if q == b || !strings.HasPrefix(s[q:], p) {
			return 0, 0, false
		}
		b = q + len(p)
	}
	a := k
	for i := t.needle - 1; i >= 0; i-- {
		q := a
		for q > 0 && a-q < 4 && slash(s[q-1]) {
			q--
		}
		p := t.parts[i]
		if q == a || q < len(p) {
			return 0, 0, false
		}
		w := s[q-len(p) : q]
		if w != p && !(i == 0 && t.drive && strings.EqualFold(w, p)) {
			return 0, 0, false
		}
		a = q - len(p)
	}
	if b < len(s) && isAlnum(s[b]) || t.short && a > 0 && isAlnum(s[a-1]) {
		return 0, 0, false
	}
	return a, b, true
}

// safeIn returns the parts of s that are safe texts, sorted and apart.
func (r *Redactor) safeIn(s string) [][2]int {
	var out [][2]int
	for i := range r.safe {
		t := &r.safe[i]
		n := t.parts[t.needle]
		for p := 0; p < len(s); {
			k := strings.Index(s[p:], n)
			if k < 0 {
				break
			}
			k += p
			p = k + len(n)
			if a, b, ok := t.at(s, k); ok {
				out = append(out, [2]int{a, b})
				p = b
			}
		}
	}
	if len(r.commit) > 0 {
		out = r.commitsIn(s, out)
	}
	if len(out) < 2 {
		return out
	}
	sort.Slice(out, func(i, j int) bool { return out[i][0] < out[j][0] })
	k := 0
	for _, x := range out[1:] {
		if x[0] <= out[k][1] {
			out[k][1] = max(out[k][1], x[1])
		} else {
			k++
			out[k] = x
		}
	}
	return out[:k+1]
}

// commitsIn adds the places of known commit names, whole or shortened as git does.
func (r *Redactor) commitsIn(s string, out [][2]int) [][2]int {
	for i := 0; i < len(s); {
		if class[s[i]]&(cUpper|cLower|cDigit) == 0 && s[i] != '_' {
			i++
			continue
		}
		a, hex := i, true
		for i < len(s) && (class[s[i]]&(cUpper|cLower|cDigit) != 0 || s[i] == '_') {
			c := s[i]
			hex = hex && (c >= '0' && c <= '9' || c >= 'a' && c <= 'f')
			i++
		}
		if !hex || i-a < 7 || i-a > 64 {
			continue
		}
		for _, c := range r.commit[s[a:a+7]] {
			if strings.HasPrefix(c, s[a:i]) {
				out = append(out, [2]int{a, i})
				break
			}
		}
	}
	return out
}

func (r *Redactor) isSafe(v string) bool {
	x := r.safeIn(v)
	return len(x) == 1 && x[0][0] == 0 && strings.Trim(v[x[0][1]:], `/\`) == ""
}
