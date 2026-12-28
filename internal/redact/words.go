package redact

import "strings"

// ordinary reports whether every part of w, a word or a name such as user-id, is a word
// of technical text or a number.
func ordinary(w string) bool {
	for a := 0; a < len(w); {
		b := a
		for b < len(w) && isAlnum(w[b]) {
			b++
		}
		if b < len(w) && w[b] >= 0x80 {
			return false
		}
		if b-a > 2 && (!ordinaryPart(w[a:b]) || b-a >= 10 && score(w[a:b]) > 48) {
			return false
		}
		a = b + 1
	}
	return true
}

func ordinaryPart(w string) bool {
	if len(w) > 24 {
		return false
	}
	var buf [26]byte
	buf[0] = ' '
	n := 1
	digit := false
	for i := 0; i < len(w); i++ {
		c := class[w[i]]
		if c&cDigit != 0 {
			digit = true
			continue
		}
		if digit || c&cUpper != 0 && i > 0 && class[w[i-1]]&cLower != 0 { // camelCase, utf8mb4: judge the parts
			return (n <= 3 || inVocabulary(buf[1:n])) && (len(w)-i <= 2 || ordinaryPart(w[i:]))
		}
		buf[n] = w[i] | 0x20
		n++
	}
	return n <= 3 || inVocabulary(buf[1:n])
}

// listed searches the vocabulary, which is sorted.
func listed(w string) bool {
	lo, hi := 1, len(vocabulary) // a word begins at lo; hi is behind a space
	for lo < hi {
		a := (lo + hi) / 2
		for a > lo && vocabulary[a-1] != ' ' {
			a--
		}
		b := a + strings.IndexByte(vocabulary[a:], ' ')
		switch x := vocabulary[a:b]; {
		case x == w:
			return true
		case x < w:
			lo = b + 1
		default:
			hi = a
		}
	}
	return false
}

// inVocabulary looks up a lower-case word, also without its ending.
func inVocabulary(w []byte) bool {
	var buf [32]byte
	look := func(w []byte, e byte) bool {
		n := 1 + copy(buf[1:28], w)
		if e != 0 {
			buf[n] = e
			n++
		}
		return listed(string(buf[1:n]))
	}
	if look(w, 0) || inList(plainWords, string(w)) {
		return true
	}
	for _, end := range [...]string{"ingly", "ings", "ing", "ied", "ies", "ed", "es", "ers", "er", "ly", "ability", "able", "ment", "ness", "ation", "s", "d"} {
		k := len(w) - len(end)
		if k < 3 || string(w[k:]) != end {
			continue
		}
		b := w[:k]
		if look(b, 0) || look(b, 'e') || look(b, 'y') || k > 3 && b[k-1] == b[k-2] && look(b[:k-1], 0) {
			return true
		}
	}
	for _, pre := range [...]string{"un", "re", "pre", "non", "sub", "multi", "auto", "over"} {
		if len(w) > len(pre)+3 && string(w[:len(pre)]) == pre && (look(w[len(pre):], 0) || inVocabulary(w[len(pre):])) {
			return true
		}
	}
	return false
}
