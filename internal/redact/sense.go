package redact

import (
	"strings"
	"sync/atomic"
	"unicode/utf8"
)

// What a word tells, in any of the languages of lexicon.go.
const (
	lexP   uint16 = 1 << iota // names a credential: password, hasło
	lexK                      // a code
	lexY                      // a key
	lexW                      // a word or phrase
	lexM                      // what makes one of those a credential: access, unlock, recovery
	lexV                      // "type", "enter": what follows is typed
	lexC                      // "do not share"
	lexS                      // "share", which needs a "not" before it
	lexX                      // "forgotten", "error": no secret follows
	lexL                      // "is"
	lexF                      // a noun that is not English
	lexD                      // a door, safe or alarm; also lexM
	lexI                      // a noun in a name such as zip_code, which says little
	lexEnd                    // the entry takes no ending
)

const lexNoun = lexK | lexY | lexW

// folded holds the letters of U+00C0 to U+017F and of U+1EA0 to U+1EF9 without accents, and
// cyrillic and greek those of U+0400 to U+045F and U+0386 to U+03CE in Latin.
const (
	folded   = "aaaaaaaceeeeiiiidnooooo?ouuuuytsaaaaaaaceeeeiiiidnooooo?ouuuuytyaaaaaaccccccccddddeeeeeeeeeegggggggghhhhiiiiiiiiiiiijjkkkllllllllllnnnnnnnnnoooooooorrrrrrssssssssttttttuuuuuuuuuuuuwwyyyzzzzzzs"
	foldedVi = "aaaaaaaaaaaaaaaaaaaaaaaaeeeeeeeeeeeeeeeeiiiioooooooooooooooooooooooouuuuuuuuuuuuuuyyyyyyyy"
	cyrillic = "eedgezijjlnckiudabvgdezzijklmnoprstufhccssuy'euaabvgdezzijklmnoprstufhccssuy'euaeedgezijjlnckiud"
	greek    = "a?eii?o?yoiavgdeziiiklmnxoprrstyfhpoiyaeiiyavgdezitiklmnxoprsstyfhpoiyoyo"
)

// fold writes the next letter of s[i:] to b, in lower case, without accent and in Latin
// letters, and returns its size: 0 if it is no letter that fold knows.
func fold(b []byte, n int, s string, i int) (int, int) {
	c := s[i]
	if c < 0x80 {
		if class[c]&(cUpper|cLower) == 0 {
			return n, 0
		}
		b[n] = c | 0x20
		return n + 1, 1
	}
	r, k := utf8.DecodeRuneInString(s[i:])
	put := byte('?')
	switch {
	case r >= 0xc0 && r < 0x180:
		put = folded[r-0xc0]
		switch r {
		case 0xdf:
			b[n] = 's'
			n++
		case 0xc6, 0xe6, 0x152, 0x153:
			b[n+1] = 'e'
			b[n] = put
			return n + 2, k
		}
	case r >= 0x400 && r < 0x460:
		put = cyrillic[r-0x400]
	case r >= 0x386 && r <= 0x3ce:
		put = greek[r-0x386]
	case r >= 0x1ea0 && r < 0x1ef9:
		put = foldedVi[r-0x1ea0]
	case r >= 0x300 && r < 0x370: // an accent by itself
		return n, k
	case r == 0x1a0 || r == 0x1a1:
		put = 'o'
	case r == 0x1af || r == 0x1b0:
		put = 'u'
	case r == 0x259 || r == 0x18f || r == 0x454 || r == 0x404:
		put = 'e'
	case r == 0x490 || r == 0x491:
		put = 'g'
	}
	if put == '\'' {
		return n, k
	}
	if put == '?' {
		return n, 0
	}
	b[n] = put
	return n + 1, k
}

// lexWord finds the longest entry that w starts with. With whole, what is left of w must
// be short enough to be an ending.
func lexWord(w []byte, whole bool) (f uint16, n int) {
	for hi := len(w); hi >= 1; {
		if hi >= 3 {
			if k := tri(w[0], w[1], w[2]); lexStart[k>>6]&(1<<(k&63)) == 0 {
				hi = 2
			}
		}
		// The last entry that is not behind w[:hi].
		lo, top := int(lexAt[w[0]-'a']), int(lexAt[w[0]-'a'+1])
		var stem, flags string
		for lo < top {
			a := (lo + top) / 2
			for a > lo && lexicon[a-1] != ' ' {
				a--
			}
			b := a
			for lexicon[b] >= 'a' {
				b++
			}
			e := b
			for lexicon[e] != ' ' {
				e++
			}
			if x := lexicon[a:b]; x <= string(w[:hi]) {
				stem, flags = x, lexicon[b:e]
				lo = e + 1
			} else {
				top = a
			}
		}
		if stem == "" {
			return 0, 0
		}
		k := 0
		for k < hi && k < len(stem) && w[k] == stem[k] {
			k++
		}
		if k < len(stem) {
			hi = k
			continue
		}
		f = 0
		for i := 0; i < len(flags); i++ {
			switch flags[i] {
			case 'P':
				f |= lexP
			case 'K':
				f |= lexK
			case 'Y':
				f |= lexY
			case 'W':
				f |= lexW
			case 'M':
				f |= lexM
			case 'V':
				f |= lexV
			case 'C':
				f |= lexC
			case 'S':
				f |= lexS
			case 'X':
				f |= lexX
			case 'L':
				f |= lexL
			case 'F':
				f |= lexF
			case 'D':
				f |= lexD
			case 'Z':
				f |= lexEnd
			}
		}
		rest := len(w) - k
		if !whole || rest == 0 || f&lexEnd == 0 && (rest <= 2 || k >= 4 && rest <= k && rest <= 6) {
			return f &^ lexEnd, k
		}
		hi = k - 1
	}
	return 0, 0
}

// sense tells what a folded word means, also when it is made of several, as
// Freischaltcode, toegangscode and adminpasswort are.
func sense(w []byte) uint16 {
	if len(w) == 1 && w[0] == 'e' {
		return lexL // è, é, е
	}
	if len(w) < 2 || len(w) > 40 {
		return 0
	}
	if len(w) < 7 && len(w) > 2 {
		if k := tri(w[0], w[1], w[2]); lexStart[k>>6]&(1<<(k&63)) == 0 {
			return 0 // the entries of one or two letters take no ending
		}
	}
	h := uint64(14695981039346656037)
	for _, c := range w {
		h = (h ^ uint64(c)) * 1099511628211
	}
	at := &senseCache[h>>32&1023]
	if x := at.Load(); x&^0xffff == h&^0xffff {
		return uint16(x)
	}
	f := senseOf(w)
	at.Store(h&^0xffff | uint64(f))
	return f
}

// senseCache remembers the last words looked up: 48 bits of a hash and what sense says.
var senseCache [1024]atomic.Uint64

func senseOf(w []byte) uint16 {
	f, n := lexWord(w, true)
	if f&lexP != 0 && len(w)-n >= 4 { // Kennwortfeld
		if g, _ := lexWord(w[n:], true); g&lexX != 0 {
			return lexX
		}
	}
	if n == len(w) || f&(lexP|lexC|lexX) != 0 || len(w) < 7 {
		return f
	}
	var all, last uint16
	at, end := 0, 0
	for p := 0; p+3 <= len(w); {
		k := tri(w[p], w[p+1], w[p+2])
		if lexStart[k>>6]&(1<<(k&63)) != 0 {
			if g, m := lexWord(w[p:], false); m >= 4 && g&(lexP|lexNoun|lexM) != 0 || m == 3 && p == 0 && g&lexM != 0 || m == 3 && p > 3 && p+m == len(w) && g&(lexK|lexW) != 0 {
				if g&lexP != 0 && (m >= 6 || p == 0) || g&(lexM|lexY|lexK) != 0 && p == 0 || all != 0 {
					all |= g
				}
				last, at, end = g, p, p+m
				p += m
				continue
			}
		}
		p++
	}
	if len(w)-end > 3 || at == 0 || len(w) < 7 {
		return f
	}
	if all&lexP != 0 || all&lexM != 0 && last&lexNoun != 0 || all&lexF != 0 && (all&lexY != 0 && last&(lexK|lexW) != 0 || all&lexK != 0 && last&lexW != 0) {
		return lexP | lexF
	}
	return f
}

// senses splits a name or word s into its words, by signs and by capitals, and returns
// what they mean together and what the last one means.
func senses(s string) (all, last uint16, joined bool) {
	var b [44]byte
	n, words := 0, 0
	flush := func(neutral bool) {
		if n == 0 {
			return
		}
		f := sense(b[:n])
		if words++; !neutral || f != 0 {
			if f == 0 && isOther(string(b[:n])) {
				last = lexX
			} else if f != 0 || n > 3 || all&(lexP|lexF) != lexP|lexF {
				last = f // but HESLO_K_DB is a password
			}
		}
		all |= f
		n = 0
	}
	prev := byte(0)
	for i := 0; i < len(s); {
		c := s[i]
		if c < 0x80 && class[c]&(cUpper|cLower) == 0 {
			flush(class[c]&cDigit != 0 && n < 2)
			prev = c
			i++
			continue
		}
		if c < 0x80 && class[c]&cUpper != 0 && (class[prev]&cLower != 0 || class[prev]&cUpper != 0 && i+1 < len(s) && class[s[i+1]]&cLower != 0) {
			flush(false)
		}
		if n >= 40 {
			return all, 0, words > 1
		}
		if c < 0x80 {
			b[n] = c | 0x20
			n++
			prev = c
			i++
			continue
		}
		m, k := fold(b[:], n, s, i)
		if k == 0 {
			flush(false)
			_, k = utf8.DecodeRuneInString(s[i:])
		}
		n = m
		if k == 0 {
			k = 1
		}
		if m == 0 {
			n = 0
		}
		prev = c
		i += k
	}
	if n > 0 && words > 0 && isNeutral(string(b[:n])) && sense(b[:n])&(lexNoun|lexP|lexM) == 0 {
		return all, last, true
	}
	flush(false)
	if all == 0 && words > 1 && len(s) <= 24 { // HomeKit
		n = 0
		for i := 0; i < len(s); i++ {
			if class[s[i]]&(cUpper|cLower) == 0 {
				return 0, last, true
			}
			b[i] = s[i] | 0x20
			n++
		}
		all = sense(b[:n])
	}
	return all, last, words > 1
}

// senseClass is classify for the names it does not know: --setup-key, KOD_DOSTEPU.
func senseClass(name string) int {
	all, last, joined := senses(name)
	if last&lexX != 0 && last&(lexP|lexNoun) == 0 {
		return 0
	}
	if all&lexY != 0 && all&lexF != 0 && strings.Contains(lowerOf(name), "api") { // clef_api
		return clsSecret
	}
	switch {
	case all&lexP != 0 && last&(lexP|lexNoun|lexM) != 0, joined && all&lexF != 0 && all&lexY != 0 && all&(lexK|lexW) != 0 && last&lexNoun != 0:
		return clsPassword
	case all&lexM == 0 || !joined || last&(lexNoun|lexM) == 0 || last&(lexNoun|lexF) == 0 && all&(lexK|lexW|lexF) == 0:
		return 0
	case all&(lexK|lexW) != 0:
		return clsPassword
	case all&lexY != 0:
		if all&lexF != 0 {
			return clsPassword
		}
		var buf [48]byte
		l := string(lowerInto(buf[:0], name[:min(len(name), 48)]))
		for _, w := range [...]string{"entry", "open", "lock", "confirm", "transaction", "invite", "claim", "guest", "restore", "registration", "public", "word"} {
			if strings.Contains(l, w) && !strings.Contains(l, "unlock") {
				return 0
			}
		}
		return clsSecret
	}
	return 0
}

// chunk is a word of the text between blanks, quotes and brackets.
type chunk struct {
	a, b  int32
	line  int32
	f     uint16
	t     int8 // how much it looks like a code: 0 to 2
	digit bool // digits only
	stop  bool // a sentence ends behind it
	colon bool // a colon or an equals sign follows
	quote bool // a quote stands before it
}

// meaning reads a short text word by word and takes what stands where a credential is
// spoken of, in any language: names that are given a value, codes next to a word that means
// code, lists under a heading, what a message asks not to share.
func (sc *scanner) meaning() {
	s := sc.s
	words := !sc.isCode() && !sc.bin
	list := make([]chunk, 0, len(s)/7+8)
	line := int32(0)
	cues := uint16(0)
	for i := 0; i < len(s); {
		c := s[i]
		if class[c]&cEnd != 0 {
			if c == '\n' {
				line++
			}
			if c == '[' {
				if e := placeholderEnd(s, i); e > i {
					i = e
					continue
				}
			}
			if (c == '=' || c == ':') && len(list) > 0 && i-int(list[len(list)-1].b) < 3 {
				list[len(list)-1].colon = true
			}
			i++
			continue
		}
		if c == ':' && len(list) > 0 && int(list[len(list)-1].b) == i {
			list[len(list)-1].colon = true
			i++
			continue
		}
		a := i
		letter, digit := false, false
		for i < len(s) && class[s[i]]&cEnd == 0 {
			if s[i] == ':' && letter && !digit && i-a < 30 && strings.IndexByte(s[a:i], '/') < 0 && i+1 < len(s) && class[s[i+1]]&cAlnum != 0 { // unlock:7781
				if f, _, _ := senses(s[a:i]); f&(lexM|lexNoun|lexP) != 0 {
					break
				}
			}
			letter = letter || class[s[i]]&(cUpper|cLower) != 0 || s[i] >= 0x80
			digit = digit || class[s[i]]&cDigit != 0
			i++
		}
		if i-a > 200 || !letter && !digit {
			if c == ':' && i-a == 1 && len(list) > 0 {
				list[len(list)-1].colon = true
			}
			continue
		}
		b := i
		x := chunk{line: line, quote: a > 0 && isQuote(s[a-1])}
		for b > a && strings.IndexByte(".,:;!?", s[b-1]) >= 0 && !(s[b-1] == '!' || s[b-1] == '?' && b < len(s) && class[s[b]]&cBreak != 0 && s[b] != ' ' && digit) || b > a+1 && s[b-1] == '!' && class[s[b-2]]&cDigit == 0 {
			b--
			x.stop = x.stop || s[b] != ':' && s[b] != ','
			x.colon = x.colon || s[b] == ':'
		}
		if a == b {
			continue
		}
		x.a, x.b = int32(a), int32(b)
		if letter && (!digit || b-a < 40) {
			x.f = sc.named(a, b, i)
		}
		if words {
			if digit || x.f&(lexP|lexNoun|lexM|lexC) == 0 && b-a > 5 && (class[s[a]]&cUpper != 0 || !lettersOnly(s[a:b])) {
				x.t = codeStrength(s[a:b])
			}
			x.digit = !letter
			// 49HO L7QJ 3Z9Z, 559 102, kzuf 9qpd: groups of one code
			if k := len(list) - 1; k >= 0 && list[k].line == line && int(list[k].b)+1 == a && !list[k].stop && !list[k].colon && s[a-1] == ' ' {
				y := &list[k]
				g, w := lastGroup(s[y.a:y.b], b-a), s[a:b]
				if low := y.f == 0 && x.f == 0 && lowerGroup(g, w); low || groupish(g) && groupish(w) {
					y.b, y.stop, y.colon = x.b, x.stop, x.colon
					y.f = 0
					y.digit = !low && y.digit && x.digit
					y.t = codeStrength(s[y.a:y.b])
					continue
				}
			}
			if x.f&lexS != 0 { // never share this, do not show it
				for k := len(list) - 1; k >= 0 && k >= len(list)-4; k-- {
					switch lowerOf(s[list[k].a:list[k].b]) {
					case "not", "never", "t", "don't", "dont", "nor", "avoid", "without":
						x.f |= lexC
					}
				}
			}
			if k := len(list) - 1; k >= 0 && b-a <= 4 && (s[a:b] == "in" || s[a:b] == "into") && list[k].b-list[k].a <= 7 { // sign in, logged in
				if l := lowerOf(s[list[k].a:list[k].b]); l == "sign" || l == "log" || l == "logs" || l == "signs" || l == "logged" || l == "signed" {
					x.f |= lexM
				}
			}
			if k := len(list) - 1; k >= 0 && b-a == 3 && strings.EqualFold(s[a:b], "use") && strings.EqualFold(s[list[k].a:list[k].b], "internal") {
				x.f |= lexC
			}
			if k := len(list) - 1; k >= 0 && b-a == 2 {
				switch w := lowerOf(s[list[k].a:list[k].b]); {
				case s[a:b] == "us" && w == "between":
					x.f |= lexC
				case s[a:b] == "in" && (w == "get" || w == "gets" || w == "got"):
					x.f |= lexM
				}
			}
			if x.colon && b-a <= 2 && lowerOf(s[a:b])[0] == 'p' { // u: acme p: x
				for k := len(list) - 1; k >= 0 && k >= len(list)-4; k-- {
					if list[k].colon && lowerOf(s[list[k].a:list[k].b])[0] == 'u' {
						x.f |= lexP | lexF
					}
				}
			}
			if b-a == 7 && strings.EqualFold(s[a:b], "sign-in") {
				x.f |= lexM
			}
			if b-a == 7 && strings.EqualFold(s[a:b], "private") && (x.colon || x.stop || i < len(s) && s[i] == ',') {
				x.f |= lexC
			}
			// mot de passe, kod do drzwi: together they are one noun.
			if x.f&(lexM|lexP|lexX) == lexM {
				for k := len(list) - 1; k >= 0 && k >= len(list)-3 && !list[k].stop && !list[k].colon && list[k].line == line; k-- {
					if g := list[k].f; g&lexNoun != 0 && g&(lexF|lexI|lexX) == lexF {
						x.f |= lexP | lexF
						break
					}
				}
			}
			cues |= x.f
			list = append(list, x)
		}
	}
	if !words {
		return
	}
	east := false
	for i := 0; i < len(s) && !east; i++ {
		east = s[i] >= 0xd6
	}
	if east {
		sc.eastern(list)
	}
	if len(list) == 0 {
		return
	}
	sc.brackets(cues)
	for i := range list { // whatever the language around them
		if x := &list[i]; x.t > 0 && !x.digit && typical(s[x.a:x.b]) {
			sc.add(int(x.a), int(x.b), "password", true)
		}
	}
	if cues&(lexP|lexNoun|lexM|lexC|lexV) == 0 {
		sc.numberedWords(list, false)
		return
	}
	sc.codes(list)
	if cues&(lexK|lexP) != 0 && cues&lexM != 0 {
		sc.grid(list)
	}
	sc.sayings(list)
	sc.numberedWords(list, cues&(lexP|lexW) != 0)
}

// assigned reports whether a lone = follows, as in program text.
func assigned(s string, b int) bool {
	for b < len(s) && s[b] == ' ' {
		b++
	}
	return b < len(s) && s[b] == '=' && b > 0 && s[b-1] == ' ' && (b+1 == len(s) || s[b+1] == ' ')
}

// codeNoun reports whether a name is what programs call any word, key or code: first_word,
// nextKey, words.
func codeNoun(name string) bool {
	l := lowerOf(name)
	for _, w := range [...]string{"first", "last", "next", "prev", "cur", "new", "old", "this", "each", "stop", "start", "input", "output", "sort", "test", "long", "short", "key", "word", "status", "exit", "error", "lang", "color", "country"} {
		if strings.HasPrefix(l, w) {
			return true
		}
	}
	return false
}

// named looks at the word s[a:b], and at its value if it is a name that has one. next is
// where the text goes on.
func (sc *scanner) named(a, b, next int) uint16 {
	s := sc.s
	p := a
	for k := b; k > a; k-- { // ?kod=, the last part of a path
		if c := s[k-1]; class[c]&cIdent == 0 && c < 0x80 && c != '.' {
			p = k
			break
		}
	}
	all, _, joined := senses(s[a:b])
	if all == 0 && !(b < len(s) && (s[a] == '-' && b-a > 7 || s[b] == '=') && strings.HasSuffix(s[a:b], "word")) {
		return 0
	}
	if all&(lexK|lexW|lexY) != 0 && all&lexP == 0 && (all&lexM == 0 || codeNoun(s[p:b])) && p < b && s[p] != '-' && assigned(s, b) {
		return lexI // word = letter * 3
	}
	if joined && all&(lexM|lexP) == 0 && s[a] != '-' && strings.IndexAny(s[a:b], "_-") > 0 && all&(lexF|lexY) != lexF|lexY { // zip_code
		return all&(lexX|lexNoun) | lexI
	}
	dash := p
	for p < b && s[p] == '-' {
		p++
	}
	if (all == 0 || all&lexY != 0 && (p > dash || all&lexF != 0) || all&lexW != 0 && p > dash || all&lexP != 0 || all&lexM != 0 && (p > dash || joined && all&lexNoun != 0)) && b-p < 100 && b < len(s) {
		c := s[b]
		if e := b; c == ' ' {
			for e < len(s) && s[e] == ' ' {
				e++
			}
			if e < len(s) && (s[e] == '=' || s[e] == ':') {
				c = '='
			}
		}
		flag := p > dash && p-dash <= 2 && (c == ' ' || c == '=')
		if flag || c == '=' || c == ':' || c == '"' || c == '\'' || c == '<' || c == '>' || c == ']' || c == '`' || sc.bin && c == '\n' || c == ',' || c == '\t' || c == '|' {
			cls := senseClass(s[p:b])
			if cls == 0 && flag {
				cls = classifyName(s[p:b])
			}
			if l := lowerOf(s[p:b]); cls == 0 && flag && (l == "word" && b+1 < len(s) && class[s[b+1]]&cUpper != 0 || strings.HasSuffix(l, "word") && len(l) > 5) && !inList(" keyword crossword stopword foreword dword qword buzzword sword reword wakeword hotword ", l[strings.LastIndexAny(l, "-_")+1:]) { // --groupword
				cls = clsPassword
			} else if cls == 0 && c == '=' && strings.HasSuffix(l, "word") && len(l) > 4 && !hasAny(l, "keyword", "crossword", "stopword", "foreword", "dword", "qword", "sword") {
				if q := b + 1; q < len(s) {
					if v := s[q : q+len(s[q:])-len(strings.TrimLeft(s[q:], "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.!#+*"))]; codeStrength(v) > 0 { // dbword=Mussel_beach4
						sc.add(q, q+len(v), "password", true)
					}
				}
			} else if cls <= clsWeak && flag && strings.HasSuffix(l, "-key") && !hasAny(l, "public", "primary", "sort", "row", "cache", "foreign", "partition", "idempot", "object", "issue", "group", "index", "test") { // --station-key <uuid>
				q := b + 1
				for q < len(s) && class[s[q]]&cBreak == 0 {
					q++
				}
				if v := s[b+1 : q]; codeStrength(v) > 0 && !isPath(v) {
					sc.add(b+1, q, "api-key", true)
				}
			}
			if cls >= clsToken && (flag || classifyName(s[p:b]) < clsToken || c == '\n') {
				if name := s[p:b]; flag {
					sc.flag(p, b, cls, name)
				} else {
					sc.key(p, b, cls, name)
				}
			}
		}
	}
	if joined && all&lexM != 0 && all&lexNoun != 0 && all&lexX == 0 {
		all |= lexP
	}
	return all
}

func hasAny(s string, words ...string) bool {
	for _, w := range words {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// lastGroup returns the last n characters of v if they are a group of their own.
func lastGroup(v string, n int) string {
	if len(v) == n || len(v) > n && v[len(v)-n-1] == ' ' {
		return v[len(v)-n:]
	}
	return ""
}

// typical reports whether v is made as people make passwords and nothing else:
// Karhu.metsa77, two strange words with a sign between and a number, or Balaton@1959.
func typical(v string) bool {
	n := len(v)
	if n < 8 || n > 40 || class[v[0]]&cUpper == 0 {
		return false
	}
	a := 1
	for a < n && class[v[a]]&cLower != 0 {
		a++
	}
	if a < 4 || a > n-3 || strings.IndexByte("._-@#+!&*?$", v[a]) < 0 && class[v[a]]&cDigit == 0 || ordinaryPart(v[:a]) {
		return false
	}
	year := func(w string) bool {
		return len(w) == 4 && atoi(w) >= 1940 && atoi(w) < 2040
	}
	if e := strings.TrimRight(v[a:], "?!"); len(e) < n-a && year(e) || strings.IndexByte("@#+!&*", v[a]) >= 0 && year(v[a+1:]) {
		return true
	}
	b := a + 1
	for b < n && class[v[b]]&(cLower|cUpper) != 0 {
		b++
	}
	return b-a > 3 && b < n && n-b <= 3 && atoi(v[b:]) >= 0 && class[v[a+1]]&cLower != 0 && !ordinaryPart(v[a+1:b])
}

// groupish is a group of a code that is written in groups: 49HO, 559.
func groupish(w string) bool {
	return len(w) >= 1 && len(w) <= 6 && (len(w) > 1 || class[w[0]]&cDigit != 0) && classesIn(w)&(cDigit|cUpper) != 0 && classesIn(w)&^(cDigit|cUpper|cTok|cIdent|cHex) == 0 && strings.IndexAny(w, "-_/+") < 0 && (classesIn(w)&cDigit != 0 || len(w) >= 4)
}

// lowerGroup reports whether v and w are two groups of a code in small letters: kzuf 9qpd.
func lowerGroup(v, w string) bool {
	if len(v) != len(w) || len(w) < 3 || len(w) > 6 {
		return false
	}
	c := classesIn(v) | classesIn(w)
	return c&(cLower|cDigit) == cLower|cDigit && c&cUpper == 0 && classesIn(v)&cLower != 0 && classesIn(w)&cLower != 0 && strings.IndexAny(v+w, "-_/+.:#*") < 0 && !(letters(v) && ordinary(v)) && !(letters(w) && ordinary(w))
}

// codeStrength tells how much v looks like a code or password by itself: 0 not at all, 1 it
// may be one, 2 it hardly is anything else.
func codeStrength(v string) int8 {
	n := len(v)
	if n < 4 || n > 80 || v[0] == '#' {
		return 0
	}
	if k := strings.IndexByte(v, '@'); k > 0 && strings.IndexByte(v[k:], '.') > 0 || strings.Count(v, "_") > 1 { // a mail address, a name
		return 0
	}
	c, sep, sym, high := uint16(0), 0, 0, false
	for i := 0; i < n; i++ {
		k := class[v[i]]
		c |= k
		switch {
		case v[i] >= 0x80:
			high = true
		case k&cAlnum != 0:
		case strings.IndexByte("-_./: ", v[i]) >= 0:
			sep++
		case strings.IndexByte("#*!@$%&?+~^", v[i]) >= 0:
			sym++
		default:
			return 0
		}
	}
	if c&cDigit == 0 {
		if high || sep+sym == 0 && c&cLower != 0 {
			return 0
		}
		if sep+sym == 0 { // KXPLQWRT
			if n >= 6 && n <= 16 && !ordinary(v) && score(v) > 40 {
				return 1
			}
			return 0
		}
		if sym == 0 && c&cLower == 0 && sep > 0 && sep < 5 && !ordinary(v) && evenGroups(v) { // WDJB-MJHT
			return 1
		}
		if sym > 0 && v[0] != '$' && v[0] != '%' && v[0] != '@' && v[n-1] != '*' && strings.IndexByte(v, '/') < 0 && passwordLike(v) && !ordinary(v) || strangeWords(strings.ReplaceAll(v, ".", "-")) && classesIn(v)&cUpper != 0 || strangeWords(v) {
			return 1
		}
		return 0
	}
	if c&(cUpper|cLower) == 0 && !high {
		return numberStrength(v, sep, sym)
	}
	if v[0] == '-' || v[0] == '^' || v[0] == '$' || v[0] == '%' || v[0] == '/' || v[0] == '~' && n > 1 && v[1] == '/' || v[0] == '.' || v[0] == '@' || isPath(v) || ticket(v) && strings.Trim(v[strings.IndexByte(v, '-'):], "-0123456789") == "" || hashAlgo(v) || strings.Contains(v, "://") || strings.Contains(v, "%20") {
		return 0
	}
	if k := strings.IndexByte(v, '@'); k > 0 && ordinary(v[:k]) && classesIn(v[k:])&(cUpper|cLower) == 0 && !(n-k == 5 && (v[k+1] == '1' || v[k+1] == '2')) { // jest@29
		return 0
	}
	if v[0]|0x20 == 'u' && n < 8 && hexOnly(strings.TrimPrefix(v[1:], "+")) || strings.Contains(v, "GPL") || strings.HasPrefix(v, "CC-") || strings.HasPrefix(v, "CC0") || strings.HasPrefix(v, "BSD-") { // a character, a licence
		return 0
	}
	if k := strings.IndexByte(v, '#'); k > 0 && n-k <= 3 && letters(v[:k]) { // PKCS#8
		return 0
	}
	if n == 4 && class[v[1]]&cDigit == 0 && class[v[2]]&cDigit != 0 && class[v[3]]&cDigit != 0 { // AD11
		return 0
	}
	if k := strings.IndexByte(v, '#'); k >= 0 && (n-k == 7 || n-k == 4) && hexOnly(v[k+1:]) && strings.IndexByte(v[:k], ':') > 0 { // color:#000000
		return 0
	}
	if isUUID(v) {
		return 1
	}
	if hexOnly(v) {
		if c&(cUpper|cLower) == cLower && (n == 7 || n == 8 || n == 12 || n >= 32) || n == 40 || n >= 32 {
			return 0
		}
		return 1
	}
	if (v[0] == '0' && v[1]|0x20 == 'x') || strings.Count(v, "/") > 2 {
		return 0
	}
	// Part by part.
	strange, upper, turns, parts, size, mixed, equal := 0, true, 0, 0, 0, 0, true
	for a := 0; a < n; {
		b := a
		for b < n && (isAlnum(v[b]) || v[b] >= 0x80) {
			b++
		}
		if b == a {
			a++
			continue
		}
		p := v[a:b]
		a = b
		if parts++; parts > 1 && len(p) != size {
			equal = false
		}
		size = len(p)
		k := classesIn(p)
		upper = upper && k&cLower == 0
		inner := 0
		for i := 1; i < len(p); i++ {
			if (class[p[i]]&cDigit != 0) != (class[p[i-1]]&cDigit != 0) {
				inner++
			}
		}
		turns += inner
		if inner > 0 && size <= 6 {
			mixed++
		}
		if len(p) > 1 && (k&(cUpper|cLower) != 0 || high && k&cDigit != 0) && (inner >= 3 || inner == 2 && n <= 8 && parts == 1 && len(p) == n || high || !ordinaryPart(p) || k&cDigit != 0 && k&cUpper != 0 && k&cLower == 0 && len(p) >= 3) {
			strange++
		}
	}
	if equal && parts >= 3 && mixed >= 2 {
		return 2 // ya44.yo09.ib9u
	}
	if strings.Count(v, ".") >= 2 && !upper && sym == 0 {
		return 0 // package.module.Class2
	}
	if sep == 1 && class[v[0]]&cUpper != 0 && v[1] == '-' && classesIn(v[2:])&(cUpper|cLower) == 0 && n >= 6 { // G-417702
		return 1
	}
	if strange == 0 && (equal && parts == 2 && mixed == 2 && size >= 4 || upper && parts >= 2 && n >= 8 && strings.IndexByte(v, '-') > 0) {
		return 1 // p0xm-44qa, QUIET-HERON-40
	}
	if strange == 0 && !(sym > 0 && passwordLike(v)) {
		return 0
	}
	if v[0]|0x20 == 'v' && class[v[1]]&cDigit != 0 && sep > 0 && (v[0] == 'v' || strings.IndexByte(v, '.') > 0) {
		return 0 // v1.2.3-rc1
	}
	if k := strings.LastIndexByte(v, '.'); k > 0 && n-k <= 5 && classesIn(v[k:])&(cDigit|cUpper) == 0 && sym == 0 && !upper {
		return 0 // a file or host name
	}
	if strings.IndexByte(v, '/') > 0 && !upper || strings.IndexByte(v, ':') > 0 && sym == 0 && !upper {
		return 0
	}
	switch {
	case upper && n >= 6 && (turns >= 2 || parts > 1 && equal), strongPassword(v), sym > 0 && n >= 8:
		return 2
	case n >= 8 && turns >= 3, n >= 10 && score(v) > 60:
		return 2
	case n < 5 && turns < 2:
		return 0
	}
	return 1
}

// evenGroups reports whether v is made of parts of one length, 3 to 6, set apart by one sign.
func evenGroups(v string) bool {
	k := strings.IndexAny(v, "-. ")
	if k < 3 || k > 6 || (len(v)+1)%(k+1) != 0 {
		return false
	}
	for i := range len(v) {
		if (v[i] == v[k]) != (i%(k+1) == k) {
			return false
		}
	}
	return true
}

// numberStrength judges what is made of digits and signs.
func numberStrength(v string, sep, sym int) int8 {
	num, group, first, dots, dash := 0, 0, 0, 0, 0
	for i := 0; i < len(v); i++ {
		switch {
		case class[v[i]]&cDigit != 0:
			num++
			group++
			continue
		case v[i] == '.':
			dots++
		case v[i] == '-' || v[i] == ' ':
			dash++
		case v[i] == ':' || v[i] == '/' || v[i] == '%' || v[i] == '$' || v[i] == '+' || v[i] == '_' || v[i] == '~':
			return 0
		}
		if first == 0 {
			first = group
		}
		group = 0
	}
	if num < 4 || num > 20 || dots == 1 || dots > 0 && (first < 2 || dots == 3 && num <= 12) {
		return 0
	}
	if len(v) == 9 && v[4] == '-' && (v[0] == '1' || v[0] == '2') && v[0] == v[5] && v[5:] > v[:4] { // 2008-2012
		return 0
	}
	if len(v) == 9 && v[4] == '-' && v[:4] < "2400" && v[5:] <= "2400" && v[:4] < v[5:] && (v[3] == '0' || v[3] == '5') && (v[8] == '0' || v[8] == '5') && v[2] < '6' && v[7] < '6' { // 0900-1730
		return 0
	}
	if dash == 2 && first == 4 && num == 8 && (v[0] == '1' || v[0] == '2') { // 2024-01-02
		return 0
	}
	return 1
}

// codes takes the chunks that look like codes where the words around them speak of one.
func (sc *scanner) codes(list []chunk) {
	s := sc.s
	head := uint16(0) // what the last line before a list says
	blank := 0
	for from := 0; from < len(list); {
		to := from
		for to < len(list) && list[to].line == list[from].line {
			to++
		}
		row := list[from:to]
		if from > 0 {
			blank = int(list[from].line-list[from-1].line) - 1
		}
		items, others := 0, 0
		for i := range row {
			if row[i].t > 0 {
				items++
			} else if row[i].b-row[i].a > 2 {
				others++
			}
		}
		under := uint16(0)
		if items > 0 && others == 0 && blank < 2 {
			under = head
		}
		took := false
		if items >= 3 && under == 0 {
			f := uint16(0)
			for i := range row {
				f |= row[i].f
			}
			if f&lexK != 0 && f&lexM != 0 && f&lexX == 0 { // recovery codes ... 1204-7783 6650-3391 9027-4418
				under = lexP
			}
		}
		for i := range row {
			x := &row[i]
			if x.t == 0 {
				continue
			}
			v := s[x.a:x.b]
			ok := under&(lexP|lexC) != 0
			if !ok {
				ok = sc.evident(list, from, from+i, to)
			}
			if ok {
				sc.add(int(x.a), int(x.b), "password", len(v) >= 6 && !ordinary(v))
				took = true
			}
		}
		if took && items > 1 { // 2446-5844 6670-2548 7334-9282: all alike
			for i := range row {
				x := &row[i]
				if x.t > 0 {
					for k := range row {
						if y := &row[k]; k != i && x.b-x.a >= 6 && alike(s[x.a:x.b], s[y.a:y.b]) && sc.taken(int(y.a)) {
							sc.add(int(x.a), int(x.b), "password", true)
							break
						}
					}
				}
			}
		}
		if others > 0 || items == 0 {
			head = 0
			for i := range row {
				head |= row[i].f
			}
			if head&lexX != 0 && head&(lexC|lexP) == 0 {
				head = 0
			}
			if head&lexM != 0 && head&(lexK|lexW|lexY) != 0 {
				head |= lexP
			}
			if head&lexF == 0 && !row[len(row)-1].colon && head&lexC == 0 && s[row[0].a] != '#' && !(row[0].a > 1 && s[row[0].a-2] == '#') && len(row) > 6 {
				head &^= lexP
			}
		} else if blank > 1 {
			head = 0
		}
		from = to
	}
}

// grid takes the column under "Code" from a table about doors, safes or accounts.
func (sc *scanner) grid(list []chunk) {
	s := sc.s
	about := uint16(0)
	for i := range list {
		about |= list[i].f
	}
	for i := range list {
		x := &list[i]
		if x.f&(lexK|lexP) == 0 || x.f&lexX != 0 {
			continue
		}
		a, b := lineBefore(s, int(x.a)), lineBreak(s, int(x.b))
		if b-a > 300 {
			continue
		}
		sep := byte(0)
		for _, c := range []byte("|,;\t") {
			if k := strings.IndexByte(s[a:b], c); k >= 0 {
				sep = c
				break
			}
		}
		cell := func(l string, n int) (int, int) { // the n-th cell of a line
			p := 0
			for ; n > 0; n-- {
				k := strings.IndexByte(l[p:], sep)
				if k < 0 {
					return 0, 0
				}
				p += k + 1
			}
			e := len(l)
			if k := strings.IndexByte(l[p:], sep); k >= 0 {
				e = p + k
			}
			for p < e && l[p] <= ' ' {
				p++
			}
			for e > p && l[e-1] <= ' ' {
				e--
			}
			return p, e
		}
		if sep == 0 {
			continue
		}
		col := strings.Count(s[a:x.a], string(sep))
		if p, e := cell(s[a:b], col); a+p != int(x.a) && !(e-p < 24) || codeStrength(s[a+p:a+e]) > 0 || about&lexD == 0 && x.f&lexP == 0 && !headed(list, i) {
			continue
		}
		for p, n := b+1, 0; p < len(s) && n < 200; n++ {
			q := lineBreak(s, p)
			c, e := cell(s[p:q], col)
			if strings.IndexByte(s[p:q], sep) < 0 {
				break
			}
			if v := s[p+c : p+e]; e > c && codeStrength(strings.Trim(v, "`#*")) > 0 {
				sc.add(p+c, p+e, "password", len(v) >= 6)
			}
			p = q + 1
		}
	}
}

// headed reports whether a line close above list[i] speaks of codes that are credentials.
func headed(list []chunk, i int) bool {
	f, line := uint16(0), int32(-1)
	for k := i - 1; k >= 0 && list[i].line-list[k].line < 5; k-- {
		if list[k].line != line {
			f, line = 0, list[k].line
		}
		if f |= list[k].f &^ lexI; line != list[i].line && f&(lexK|lexP) != 0 && f&lexM != 0 && f&lexX == 0 {
			return true
		}
	}
	return false
}

// taken reports whether one of the last spans starts at p.
func (sc *scanner) taken(p int) bool {
	for i := len(sc.spans) - 1; i >= 0 && i > len(sc.spans)-60; i-- {
		if sc.spans[i].s == p {
			return true
		}
	}
	return false
}

// alike reports whether two codes are written the same way: same length, same signs.
func alike(v, w string) bool {
	if len(v) != len(w) {
		return false
	}
	for i := 0; i < len(v); i++ {
		if isAlnum(v[i]) != isAlnum(w[i]) || !isAlnum(v[i]) && v[i] != w[i] {
			return false
		}
	}
	return true
}

// evident weighs the words around list[i], which is in the line list[from:to].
func (sc *scanner) evident(list []chunk, from, i, to int) bool {
	s := sc.s
	x := &list[i]
	v := s[x.a:x.b]
	if x.digit && x.a > 1 && s[x.a-1] == '(' && class[s[x.a-2]]&cIdent != 0 { // varchar(1024)
		return false
	}
	seen := uint16(0)
	score, near, dnear := 0, 99, 99 // how far the noun and the door are
	prev := chunk{}                 // the word before, on the same line
	told := false                   // "is" or a colon stands right before
	if i > from {
		prev = list[i-1]
		p := &prev
		told = strings.HasPrefix(s[p.b:x.a], " ->") || strings.HasPrefix(s[p.b:x.a], " →") || p.colon || p.f&lexL != 0 || inList(" is was be now still s it's its = ", lowerOf(s[p.a:p.b]))
	}
	if !told && prev.b > 0 && x.digit {
		told = inList(" to with till til avec con mit auf na naar ser com met på su sur a ", lowerOf(s[prev.a:prev.b]))
	}
	signs := !x.digit || strings.IndexAny(v, "-#*. ") > 0 || x.b < int32(len(s)) && (s[x.b] == '#' || s[x.b] == '*')
	for k := i - 1; k >= from && k >= i-12; k-- {
		d := i - k
		y := &list[k]
		if y.stop && d > 3 {
			break
		}
		f := y.f
		if f&lexI != 0 {
			f &^= lexNoun
			if x.t > 0 && !x.digit && d == 1 {
				f = y.f &^ lexY
			}
		}
		if d > 5 {
			f &^= lexV
		}
		if d > 9 {
			f &^= lexNoun | lexP
		}
		if f&lexX != 0 && d <= 3 && f&(lexP|lexM) == 0 && !(told && !x.digit && i-2 >= from && list[max(from, i-2)].f&(lexP|lexF) == lexP|lexF) && !(f&lexF == 0 && d > 2 && x.t > 1) {
			score -= 2
		}
		if f&(lexP|lexNoun) != 0 {
			near = min(near, d)
		}
		if f&lexD != 0 {
			dnear = min(dnear, d)
		}
		seen |= f
	}
	after := uint16(0)
	for k := i + 1; k < to && k <= i+7; k++ {
		if list[k-1].stop {
			break
		}
		after |= list[k].f
	}
	seen |= after & (lexP | lexNoun | lexM | lexF)
	if i > from && (x.t == 2 || prev.f&lexI != 0 && !x.digit) && told && seen&lexNoun != 0 && prev.f&lexX == 0 {
		return true // guard_code=GH-71KP.X4M8, join key for the server: 7YQ-20M-XKD
	}
	for k := max(0, i-45); k < len(list) && k < i+30; k++ {
		if list[k].f&lexC != 0 && list[k].line-x.line < 3 && x.line-list[k].line < 4 {
			if list[k].line == x.line || to-from <= 3 {
				seen |= lexC
			}
		}
	}
	if x.digit && x.b-x.a == 4 && (v[:2] == "19" || v[:2] == "20") && near == 99 {
		return false // a year
	}
	if near <= 3 && told && seen&lexK != 0 && seen&lexM == 0 { // front: {code: 4417A} under doors:
		for k := from - 1; k >= 0 && x.line-list[k].line < 4; k-- {
			seen |= list[k].f & lexM
		}
	}
	if i+1 < to && !x.stop && (list[i+1].f&lexL != 0 || s[list[i+1].a:list[i+1].b] == "is") && after&(lexNoun|lexP) != 0 {
		told = true // 771203 is your code
	}
	strong := seen&lexNoun != 0 && seen&lexM != 0
	if score == 0 && seen&lexK != 0 && (told || near == 1) {
		score++
	}
	if !x.digit && (seen&lexV != 0 && (classesIn(v)&cLower == 0 || prev.f&lexV != 0 && seen&lexM != 0) || told && seen&lexK != 0 || near == 1 && seen&lexP != 0) {
		score++
	}
	if strong && (near <= 3 || told || seen&(lexD|lexF) == lexD|lexF && dnear == 1) {
		score++
	}
	switch {
	case seen&lexP != 0 && (seen&lexF != 0 || strong):
		score += 3
	case seen&lexP != 0:
		score += 2
	}
	for _, f := range [...]uint16{lexK, lexY, lexW, lexM, lexV} {
		if seen&f != 0 {
			score++
		}
	}
	if seen&lexC != 0 {
		score += 2
		if classesIn(v)&(cLower|cDigit) == cDigit && !x.digit {
			score++
		}
	}
	if score >= 0 && seen&lexM != 0 && seen&lexX == 0 && x.digit && (told && signs || told && !prev.colon && x.b-x.a > 4 && (i+1 >= to || x.stop) || signs && x.b-x.a > 7 && i-from >= 2 && list[i-2].f&lexM != 0) {
		return true // lockbox: 0-4-4-1, the override is 445566, setup payload 3497-011-2332
	}
	if !x.digit && i > from+1 && refusedWith(s, list[max(from, i-5):i]) {
		return true
	}
	if !x.digit && i > from+1 && prev.f&lexW != 0 && strings.Contains(lowerOf(s[max(lineBefore(s, int(x.a)), int(x.a)-40):x.a]), "user") {
		return true // user ella, word Sorrel_soup4
	}
	unit := i+1 < to && !x.stop && !x.quote && list[i+1].a == x.b+1 && letters(s[list[i+1].a:list[i+1].b]) && !inList(" and then to at on or hash star pound key for in before after und et y e i og och ", lowerOf(s[list[i+1].a:list[i+1].b]))
	at := i + 1
	if at+1 < to && inList(" then and puis dann und y e luego poi potem i og och en ", lowerOf(s[list[at].a:list[at].b])) {
		at++
	}
	keypad := x.digit && (x.b < int32(len(s)) && (s[x.b] == '#' || s[x.b] == '*') || strings.IndexAny(v, "#*") > 0 || at < to && !x.stop && inList(" star hash pound asterisk etoile étoile dièse raute rautetaste sternchen stern almohadilla asterisco cancelletto hekje sterretje krzyżyk gwiazdka cardinal ", lowerOf(s[list[at].a:list[at].b])))
	spaced := x.digit && strings.Count(v, " ") > 2 && len(v) == 2*strings.Count(v, " ")+1 && prev.f&lexV != 0 // press 5 7 7 0
	if spaced || x.digit && seen&lexX == 0 && near <= 2 && seen&lexP != 0 && (!unit || signs) {
		return true
	}
	if keypad && (i > from || x.b-x.a >= 6) && seen&lexX == 0 {
		return true // enter 60517#
	}
	if seen&lexX == 0 && told && !x.digit && i > from && prev.f&(lexM|lexX) == lexM && x.b-x.a >= 6 && s[prev.b] == ':' && (x.t > 1 || !strings.EqualFold(s[prev.a:prev.b], "license")) {
		return true // geheim: Quark3
	}
	if score >= 0 && seen&lexX == 0 && (x.digit && signs && x.b-x.a >= 6 && near <= 4 && seen&(lexK|lexF) == lexK|lexF || x.digit && !unit && dnear >= 2 && dnear <= 3 || seen&lexD != 0 && (told && !unit && strings.IndexByte(s[prev.a:prev.b], '_') < 0 || signs && x.digit && x.b-x.a >= 6) || seen&lexM != 0 && x.t == 2 && told && x.colon == false || seen&lexC != 0 && x.digit && x.b-x.a >= 6 && !unit) {
		return true // alarm: 6120, unlock = 77KX-PQ01-MM3T
	}
	if seen&(lexP|lexNoun|lexC) == 0 && !(seen&lexM != 0 && seen&lexV != 0) {
		return false
	}
	if x.t == 1 && (x.digit || isUUID(v)) {
		if num := x.b - x.a; score == 2 && num < 6 && !(told && seen&lexK != 0 || signs) && seen&(lexM|lexV) != lexM|lexV {
			return false
		}
		if seen&(lexP|lexK|lexC) == 0 && unit {
			return false // type 4096 bytes
		}
		return score >= 3 || score == 2 && (seen&lexK != 0 && (told || near == 1) || near <= 2 && seen&lexC != 0 || seen&(lexM|lexV) == lexM|lexV)
	}
	return score >= 4-int(x.t)
}

// refusedWith reports whether the words say that somebody was refused with what follows.
func refusedWith(s string, l []chunk) bool {
	n := len(l) - 1
	if !inList(" with con mit avec com med met för für for per dla pour using ile с для z s ", lowerOf(s[l[n].a:l[n].b])) {
		return false
	}
	for _, x := range l[:n] {
		w := strings.ToLower(s[x.a:x.b])
		if hasAny(w, "denied", "refus", "reject", "denegad", "negad", "negat", "verweiger", "abgelehnt", "geweigerd", "nekad", "avvist", "afvist", "odmow", "zabron", "odepřen", "elutas", "respins", "отказ", "запрещ", "відмов", "reddedil", "failed", "invalid") {
			return true
		}
	}
	return false
}

const notPhrase = " the and are was for not with that this from has have but you your our their its when which will can must should were too now only never into onto all any out use using then than there here them they she his her who how why what where also after before while until about over under again please just "

// sayings takes passphrases of several words, and single words of other languages, where a
// sentence tells one.
func (sc *scanner) sayings(list []chunk) {
	s := sc.s
	last := func(i int) bool {
		x := &list[i]
		return x.stop || i+1 == len(list) || list[i+1].line != x.line || strings.IndexByte(",;(", e1(s, int(x.b))) >= 0
	}
	for i := range list {
		if x := &list[i]; x.quote {
			q := int(x.a)
			e := closeQuote(s, q, s[q-1], 0)
			if e <= q || e-q > 80 || !strings.HasPrefix(s[e+1:], " as ") && !strings.HasPrefix(s[e+1:], " is ") {
				continue
			}
			f := uint16(0)
			for k := i + 1; k < len(list) && int(list[k].a) < e+40 && list[k].line == x.line; k++ {
				if int(list[k].a) > e {
					f |= list[k].f
				}
			}
			if v := s[q:e]; (f&lexP != 0 || f&lexW != 0 && f&(lexK|lexM) != 0) && len(v) >= 5 && !trouble(v) && !spokenField(v) && !ordinary(v) && strings.IndexAny(v, "<>{}()=$%/\n") < 0 {
				sc.add(q, e, "password", true) // 'crimson yak' as the code word
			}
		}
	}
	for i := 0; i+1 < len(list); i++ {
		x := &list[i]
		if x.f&(lexP|lexW|lexK|lexV|lexL) == 0 && !x.colon && s[list[i+1].b:min(len(s), int(list[i+1].b)+1)] != "," {
			continue
		}
		seen, noun, wrong := uint16(0), -1, false
		for k := i; k >= 0 && k > i-8 && list[k].line == x.line && !(k < i && list[k].stop); k-- {
			seen |= list[k].f
			wrong = wrong || noun < 0 && list[k].f&(lexX|lexP) == lexX
			if noun < 0 && list[k].f&(lexP|lexW|lexK) != 0 {
				noun = k
			}
		}
		use := x.f&lexV != 0 && noun < 0 || x.colon && seen&lexW != 0 && noun >= i-3 // phrase in use: ...
		if x.stop || seen&lexP == 0 && seen&(lexK|lexW) != lexK|lexW && !use && !(seen&lexM != 0 && seen&(lexW|lexV|lexK) != 0) {
			continue
		}
		j := i + 1
		y := &list[j]
		if y.line == x.line+1 && !x.colon && x.f&lexP != 0 && (j+1 == len(list) || list[j+1].line != y.line) && y.f == 0 {
			k := i
			for k > 0 && list[k-1].line == x.line {
				k--
			}
			if v := s[y.a:y.b]; i-k < 5 && lettersOnly(v) && len(v) >= 6 && !ordinary(v) && !commonWord(v) && lineBreak(s, int(y.b)) == int(y.b) {
				sc.add(int(y.a), int(y.b), "password", false)
			}
			continue
		}
		if y.line != x.line && !(x.colon && y.line == x.line+1) {
			continue
		}
		told := x.colon || x.f&lexL != 0 || lowerOf(s[x.a:x.b]) == "is" || lowerOf(s[x.a:x.b]) == "was"
		// One word: das Losungswort sommerfahrrad, hasło to kasztanpierogi.
		v := s[y.a:y.b]
		quiet := false
		for k := j + 1; k < len(list) && k < j+9 && list[k].line == y.line; k++ {
			quiet = quiet || list[k].f&lexC != 0
		}
		if seen&lexF != 0 && !wrong && noun >= 0 && (noun == i || told || quiet && noun >= i-3 && s[y.b] == ',') && y.f == 0 && len(v) >= 6 && lettersOnly(v) && last(j) && !commonWord(v) && !(noun == i && !told && (i == 0 || list[i-1].line != x.line) && !y.stop) && !trouble(v) {
			sc.add(int(y.a), int(y.b), "password", false)
			continue
		}
		if seen&lexF != 0 && noun >= i-3 && noun >= 0 && (list[noun].f&lexP != 0 || seen&lexM != 0) && told && y.f == 0 && y.t == 0 && len(v) >= 6 && (classesIn(v)&cDigit != 0 || strings.IndexAny(v[1:len(v)-1], "_-.") >= 0 && last(j)) && !ordinary(v) && !isPath(v) && !hexOnly(v) && strings.IndexAny(v, "/@:") < 0 {
			sc.add(int(y.a), int(y.b), "password", false)
			continue
		}
		// Alarm word: rutabaga. Or alone on the line below: guest wifi password / cinnamonswirl.
		if (x.colon && seen&lexW != 0 && seen&lexM != 0 && noun < i && noun >= 0 && s[min(int(x.b), len(s)-1)] == ':' || x.colon && noun == i && (x.f&(lexW|lexP) != 0 || i > 0 && list[i-1].f&lexK != 0 && x.f&lexW != 0) && s[min(int(x.b), len(s)-1)] == ':' || x.f&lexV != 0 && !x.colon && noun >= 0 && noun == i-1 && list[noun].f&lexW != 0) && (seen&lexM != 0 || seen&(lexK|lexW) == lexK|lexW) && !y.quote && y.f == 0 && len(v) >= 5 && lettersOnly(v) && last(j) && !commonWord(v) && !ordinary(v) && !trouble(v) {
			sc.add(int(y.a), int(y.b), "password", false)
			continue
		}
		if y.quote {
			q := int(y.a)
			if e := closeQuote(s, q, s[q-1], 0); e > q && e-q < 80 {
				v := s[q:e]
				if n := strings.Count(v, " "); (n >= 1 && (!use || n >= 2 && classesIn(v)&cUpper == 0) || told && s[x.b] != '=' && len(v) >= 5 && y.f == 0 && noun >= 0) && n < 9 && strings.IndexAny(v, "<>{}()=$%:/\n") < 0 && !trouble(v) && !spokenField(v) && lettersOnly(strings.ReplaceAll(v, " ", "")) && (!ordinary(v) || told && seen&lexF == 0 && n != 1) {
					sc.add(q, e, "password", true)
				}
			}
			continue
		}
		// Several words up to the end of the sentence.
		n, strange, e := 0, 0, j
		for ; e < len(list) && list[e].line == y.line && n < 9; e++ {
			v := s[list[e].a:list[e].b]
			if !lettersOnly(v) || len(v) < 3 || class[v[0]]&cUpper != 0 || list[e].f&(lexX|lexP|lexL|lexC) != 0 || inList(notPhrase, v) || e > j && list[e].a != list[e-1].b+1 {
				break
			}
			n++
			if !ordinaryPart(v) {
				strange++
			}
			if last(e) {
				e++
				break
			}
		}
		if n < 3 && !(n == 2 && told && seen&lexF != 0 && seen&lexP != 0 && strange == 2) || n > 8 || strange == 0 || (use && seen&(lexP|lexM) == 0 && (strange*3 < n*2 || n < 4 || x.f&lexV != 0 && strange < n)) || strange*2 < n && !told && x.f&(lexP|lexW) == 0 {
			continue
		}
		if !last(e-1) && !(e < len(list) && inList(" and then to und et y e i og och en ", s[list[e].a:list[e].b])) || seen&lexF != 0 && !told {
			continue
		}
		sc.add(int(y.a), int(list[e-1].b), "password", true)
	}
}

// e1 returns the byte at p, looking past one blank for a bracket.
func e1(s string, p int) byte {
	if p+1 < len(s) && s[p] == ' ' && s[p+1] == '(' {
		return '('
	}
	if p < len(s) {
		return s[p]
	}
	return '.'
}

// lettersOnly reports whether v has only letters, of any alphabet.
func lettersOnly(v string) bool {
	for i := 0; i < len(v); i++ {
		if class[v[i]]&(cUpper|cLower) == 0 && v[i] < 0x80 {
			return false
		}
	}
	return v != ""
}

// numberedWords takes recovery words written as a numbered list, on one line or many.
func (sc *scanner) numberedWords(list []chunk, told bool) {
	s := sc.s
	for i := 0; i+1 < len(list); i++ {
		if list[i].b-list[i].a > 2 || s[list[i].a] != '1' || list[i].b-list[i].a != 1 {
			continue
		}
		n, bip, k := 0, 0, i
		for ; k+1 < len(list) && n < 34; k += 2 {
			v, w := s[list[k].a:list[k].b], s[list[k+1].a:list[k+1].b]
			if len(v) > 2 || atoi(v) != n+1 || !lettersOnly(w) || len(w) < 3 || len(w) > 12 {
				break
			}
			if n > 0 && list[k-1].line != list[k].line && list[k].line != list[k-1].line+1 {
				break
			}
			if len(w) <= 8 && classesIn(w)&cUpper == 0 && w[0] < 0x80 && bipWord(w) {
				bip++
			}
			n++
		}
		if n >= 8 && (bip == n || told && bip*2 >= n || told && n >= 10) {
			sc.add(int(list[i].a), int(list[k-1].b), "seed-phrase", true)
			for j := i + 1; j < k; j += 2 {
				sc.add(int(list[j].a), int(list[j].b), "seed-phrase", false)
			}
			i = k - 1
		}
	}
}

func atoi(s string) (n int) {
	for i := 0; i < len(s); i++ {
		if class[s[i]]&cDigit == 0 {
			return -1
		}
		n = n*10 + int(s[i]-'0')
	}
	return
}

// brackets takes X from (guest, X), login[admin,X] and lists of 32 or 64 bytes.
func (sc *scanner) brackets(cues uint16) {
	s := sc.s
	for i := 0; i < len(s); i++ {
		if s[i] != '(' && s[i] != '[' {
			continue
		}
		lim := min(len(s), i+90)
		e, mid, parts := i+1, 0, 0
		for e < lim && strings.IndexByte("()[]{}<>\n\"'`=", s[e]) < 0 {
			if strings.IndexByte(",|/;:", s[e]) >= 0 {
				mid = e
				parts++
			}
			e++
		}
		if k := strings.IndexByte(s[i:min(e, len(s))], ','); k > 0 && strings.Count(s[i:min(e, len(s))], ",") == 1 {
			mid, parts = i+k, 1
		}
		if e < len(s) && (class[s[i+1]]&cDigit != 0 || s[i+1] <= ' ') && s[i] == '[' {
			if z := byteList(s, i); z > 0 {
				sc.add(i, z, "private-key", true)
				i = z
				continue
			}
		}
		if parts != 1 || e >= lim || s[e] != ')' && s[e] != ']' {
			continue
		}
		u, v := strings.TrimSpace(s[i+1:mid]), strings.TrimSpace(s[mid+1:e])
		if len(u) < 2 || len(u) > 40 || len(v) < 5 || strings.IndexByte(v, ' ') >= 0 || strings.IndexByte(u, ' ') >= 0 || classesIn(u)&(cUpper|cLower) == 0 || ordinary(v) || !letters(v) && codeStrength(v) == 0 && !passwordLike(v) || isPath(v) || strings.HasSuffix(v, "...") || hashAlgo(v) || isUUID(v) || hexOnly(v) {
			continue
		}
		w := lowerOf(u)
		ok := inList(" admin administrator root guest user viewer operator demo test tester service support manager owner staff visitor reader anonymous maint kiosk cashier ", w) || strings.IndexByte(u, '@') > 0
		before := lowerOf(s[max(0, i-60, lineBefore(s, i)):i])
		for _, x := range [...]string{"login", "log in", "sign in", "account", "credential", "creds", "user", "passw", "auth", "://", "admin", "refused", "denied", "rejected"} {
			ok = ok || strings.Contains(before, x)
		}
		if i > 0 && class[s[i-1]]&cBreak == 0 && (s[i] == '(' || sc.field != fieldCommand) || s[i+1] == ' ' || !ok && (cues&lexC == 0 || codeStrength(v) < 2) {
			continue
		}
		p := mid + 1 + strings.Index(s[mid+1:e], v)
		sc.add(p, p+len(v), "password", true)
	}
}

// byteList returns the end of a list of exactly 32 or 64 numbers below 256 that starts at
// i, or 0: that is how some wallets keep a private key.
func byteList(s string, i int) int {
	n, distinct := 0, 0
	var seen [256]bool
	p := i + 1
	for p < len(s) && p-i < 700 {
		for p < len(s) && (s[p] <= ' ' || s[p] == ',') {
			p++
		}
		if p < len(s) && s[p] == ']' {
			if (n == 32 || n == 64) && distinct*3 > n*2 && !steady(s[i+1:p]) {
				return p + 1
			}
			return 0
		}
		q, x := p, 0
		for q < len(s) && q-p < 4 && class[s[q]]&cDigit != 0 {
			x = x*10 + int(s[q]-'0')
			q++
		}
		if q == p || x > 255 {
			return 0
		}
		if !seen[x] {
			seen[x] = true
			distinct++
		}
		n++
		p = q
	}
	return 0
}

// steady reports whether the numbers of a list mostly go up, as those of a table do.
func steady(s string) bool {
	up, n, last := 0, 0, -1
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r < '0' || r > '9' }) {
		x := atoi(f)
		if x >= last {
			up++
		}
		last = x
		n++
	}
	return up*4 > n*3
}

// easternPass and easternCode are words for a password and for a code in scripts that do
// not set words apart or that fold does not know.
var easternPass = [...]string{
	// Chinese, Japanese, Korean
	"密码", "密碼", "口令", "暗号", "暗號", "パスワード", "パスコード", "パスフレーズ", "合言葉", "合い言葉", "비밀번호", "암호", "패스워드", "암구호", "비번",
	// Arabic, Persian, Urdu, Hebrew
	"كلمة السر", "كلمة المرور", "كلمة مرور", "كلمة سر", "گذرواژه", "رمز عبور", "کلمه عبور", "پاس ورڈ", "סיסמה", "סיסמא", "סיסמת", "סיסמתך",
	// Languages of India
	"पासवर्ड", "पासवर्ड", "कूटशब्द", "পাসওয়ার্ড", "পাসওয়ার্ড", "પાસવર્ડ", "ਪਾਸਵਰਡ", "கடவுச்சொல்", "పాస్‌వర్డ్", "పాస్వర్డ్", "ಪಾಸ್‌ವರ್ಡ್", "ಪಾಸ್ವರ್ಡ್", "പാസ്‌വേഡ്", "പാസ്വേഡ്", "මුරපද",
	// Thai, Lao, Khmer, Burmese, Georgian, Armenian, Amharic, Vietnamese
	"รหัสผ่าน", "ລະຫັດຜ່ານ", "ពាក្យសម្ងាត់", "စကားဝှက်", "პაროლ", "გასაღებ", "գաղտնաբառ", "ծածկագիր", "የይለፍ", "mật khẩu", "mật mã", "Mật khẩu",
}

var easternCode = [...]string{
	"密钥", "密鑰", "金鑰", "验证码", "驗證碼", "动态码", "动态密", "解锁码", "解鎖碼", "激活码", "啟用碼", "恢复码", "备用码", "访问码", "存取碼", "门禁码", "校验码", "授权码", "提取码", "开门码", "通行码", "安全码", "暗码", "番号は", "番号:", "キーは", "キー:", "キー：", "码是", "碼是", "码为", "碼為", "码：", "碼：", "码:", "碼:",
	"暗証番号", "暗証", "認証", "確認コード", "解除", "アクセスコード", "復元コード", "シークレット", "秘密の", "キーコード", "コードは", "ピンコード", "暗唱番号",
	"금고 번호", "인증번호", "인증 코드", "인증코드", "확인 코드", "액세스 코드", "접속 코드", "접근 코드", "해제 코드", "복구 코드", "비밀 코드", "출입 코드", "보안 코드", "활성화 코드", "코드는", "코드:",
	"رمز", "مفتاح", "كود", "شفرة", "کد", "کلید", "کوڈ", "خفیہ", "קוד", "מפתח", "कोड", "गुप्त", "कूट", "पिन", "সংকেত", "কোড", "গোপন", "કોડ", "ਕੋਡ", "குறியீடு", "రహస్య", "కోడ్", "ಕೋಡ್", "കോഡ്", "කේත",
	"รหัส", "โค้ด", "ລະຫັດ", "លេខកូដ", "កូដ", "ကုဒ်", "კოდ", "կոդ", "ኮድ", "mã ", "Mã ", "khóa",
}

// eastern takes the first Latin word or number that follows one of them.
func (sc *scanner) eastern(list []chunk) {
	s := sc.s
	sc.easternWords(easternPass[:], true)
	for _, w := range [...]string{"勿", "不要告诉", "不要告訴", "不要分享", "保密", "教えない", "共有しない", "内緒", "알려주지", "공유하지", "لا تشارك", "سري", "به کسی", "אל תשתף", "אל תמסור", "סודי", "न बताएं", "साझा न", "শেয়ার করবেন না", "பகிர", "อย่าบอก", "ห้ามบอก", "đừng chia sẻ", "không chia sẻ"} {
		if k := strings.Index(s, w); k >= 0 {
			for i := range list {
				if x := &list[i]; x.t > 0 && int(x.a) > k-260 && int(x.a) < k+160 {
					sc.add(int(x.a), int(x.b), "password", x.b-x.a >= 6)
				}
			}
		}
	}
	sc.easternWords(easternCode[:], false)
}

func (sc *scanner) easternWords(list []string, pass bool) {
	s := sc.s
	for _, w := range list {
		if !sc.grams.has(w) {
			continue
		}
		for at, n := 0, 0; n < 20; n++ {
			k := strings.Index(s[at:], w)
			if k < 0 {
				break
			}
			at += k + len(w)
			lim := min(len(s), at+110)
			told := false
			for p := at; p < lim && s[p] != '\n'; {
				if c := s[p]; c >= 0x80 || !isAlnum(c) {
					if strings.HasPrefix(s[p:], "。") {
						break
					}
					if strings.HasPrefix(s[p:], "「") || strings.HasPrefix(s[p:], "『") || strings.HasPrefix(s[p:], "“") {
						if e := strings.IndexAny(s[p+3:lim], "」』”"); e > 5 && s[p+3] >= 0x80 {
							if p-at < 10 {
								sc.add(p+3, p+3+e, "password", false)
							}
							break
						}
					}
					told = told || c == ':' || c == '='
					p++
					continue
				}
				a := p
				for p < lim && class[s[p]]&cBreak == 0 && s[p] < 0x80 && strings.IndexByte(",;()<>[]{}|", s[p]) < 0 {
					p++
				}
				v := strings.TrimRight(s[a:p], ".:!")
				for q := p; q+1 < lim && s[q] == ' ' && groupish(v[max(0, len(v)-4):]); { // 559 102
					e := q + 1
					for e < len(s) && isAlnum(s[e]) {
						e++
					}
					if !groupish(s[q+1:e]) || classesIn(s[q+1:e])&cDigit == 0 {
						break
					}
					v, q, p = s[a:e], e, e
				}
				if t := codeStrength(v); t > 0 && (pass || t > 1 || a-at < 40 || classesIn(v)&(cUpper|cLower) == 0) || pass && len(v) >= 6 && !ordinary(v) && letters(v) && (told || a-at < 14) {
					sc.add(a, a+len(v), "password", len(v) >= 6)
					break
				}
				if len(v) > 3 {
					break
				}
			}
		}
	}
}
