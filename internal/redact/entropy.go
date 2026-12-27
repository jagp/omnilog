package redact

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"sync"
)

// Character classes.
const (
	cTok   uint16 = 1 << iota // [A-Za-z0-9_+/-]: a run of these is examined as one token
	cUpper                    //
	cLower                    //
	cDigit                    //
	cHex                      // [0-9a-fA-F]
	cIdent                    // [A-Za-z0-9_-]
	cStop                     // non-token characters the main loop must look at
	cBreak                    // white space, quotes, control characters
	cSym                      // punctuation people put in passwords
	cShell                    // ends a shell word, or starts a new command
	cEnd                      // ends a word in running text: white space, quotes, brackets, = , ;
	cAlnum = cUpper | cLower | cDigit
)

var (
	tablesOnce sync.Once
	class      [256]uint16
	classOf    [256]uint8  // model class; 56 for anything else
	trigram    [512]uint64 // bit set of the three-letter beginnings of context words
	prefixAt   [256][]int16
	argNames   [128]uint64 // bit set of the hashes of the names in args
)

const classes = 57

func initTables() { tablesOnce.Do(buildTables) }

func buildTables() {
	for c := 0; c < 256; c++ {
		b := byte(c)
		classOf[c] = 56
		switch {
		case b >= 'a' && b <= 'z':
			class[c], classOf[c] = cTok|cLower|cIdent, b-'a'
		case b >= 'A' && b <= 'Z':
			class[c], classOf[c] = cTok|cUpper|cIdent, 26+b-'A'
		case b >= '0' && b <= '9':
			class[c], classOf[c] = cTok|cDigit|cHex|cIdent, 52
		case b == '_':
			class[c], classOf[c] = cTok|cIdent, 53
		case b == '-':
			class[c], classOf[c] = cTok|cIdent, 54
		case b == '/':
			class[c], classOf[c] = cTok, 55
		case b == '+':
			class[c] = cTok
		case b == '\\':
			class[c] = cStop
		case b == '"' || b == '\'':
			class[c] = cBreak | cStop
		case b <= ' ' || b == '"' || b == '\'' || b == '`' || b == 0x7f:
			class[c] = cBreak
		}
		if b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F' {
			class[c] |= cHex
		}
	}
	for _, c := range []byte("!@#$%^&*?") {
		class[c] |= cSym
	}
	for _, c := range []byte("!@#$%^&*:[({\xe5\xe3\xd0\xc5") {
		class[c] |= cStop
	}
	for i := 0; i < len(triggers); i += 4 {
		k := tri(triggers[i], triggers[i+1], triggers[i+2])
		trigram[k>>6] |= 1 << (k & 63)
	}
	for c := range class {
		if class[c]&cBreak != 0 || strings.IndexByte("()[]{}<>|=,;", byte(c)) >= 0 {
			class[c] |= cEnd
		}
	}
	for _, c := range []byte(";|&()`{}<>\"'\\") {
		class[c] |= cShell
	}
	for i := range args {
		for l, a := args[i].names, 1; a < len(l); {
			b := a + strings.IndexByte(l[a:], ' ')
			h := nameHash(l[a:b])
			argNames[h>>6] |= 1 << (h & 63)
			a = b + 1
		}
	}
	for i, p := range prefixes {
		prefixAt[p.s[0]] = append(prefixAt[p.s[0]], int16(i))
	}
}

func tri(a, b, c byte) uint32 {
	return (uint32(a&31)<<10 | uint32(b&31)<<5 | uint32(c&31)) & 0x7fff
}

func isAlnum(c byte) bool { return class[c]&cAlnum != 0 }

func classesIn(s string) (c uint16) {
	for i := 0; i < len(s); i++ {
		c |= class[s[i]]
	}
	return c
}

// Costs of one uniformly random character, in sixths of a nat.
const (
	cost62 = 25
	cost36 = 21
	cost26 = 19
	cost16 = 16
)

// randomness measures how much better "random characters" explains the most random
// stretch of s than "ordinary text" does, in sixths of a nat, and where that stretch is.
func randomness(s string, per int) (best, from, to int) {
	cur, start := 0, 0
	prev := 53 * classes
	for i := 0; i < len(s); i++ {
		k := int(classOf[s[i]])
		x := int(model[prev+k]) - 35 - per
		prev = k * classes
		if cur <= 0 {
			cur, start = 0, i
		}
		cur += x
		if cur > best {
			best, from, to = cur, start, i+1
		}
	}
	return
}

func alphabetCost(c uint16) int {
	switch {
	case c&cUpper != 0 && c&cLower != 0:
		return cost62
	case c&cDigit != 0:
		return cost36
	default:
		return cost26
	}
}

// score is the randomness of s with the alphabet it appears to use.
func score(s string) int {
	c := classesIn(s)
	if hexOnly(s) && c&cDigit != 0 {
		b, _, _ := randomness(s, cost16)
		if c&(cUpper|cLower) == 0 {
			return 0
		}
		return b
	}
	b, _, _ := randomness(s, alphabetCost(c))
	return b
}

func hexOnly(s string) bool {
	var c uint16
	for i := 0; i < len(s); i++ {
		if class[s[i]]&cHex == 0 {
			return false
		}
		c |= class[s[i]]
	}
	return c&(cUpper|cLower) != cUpper|cLower
}

// weakRandom is the test for values whose name already hints at a secret.
func weakRandom(v string) bool {
	if len(v) < 8 {
		return false
	}
	c := classesIn(v)
	if c&(cUpper|cLower) == 0 || publicDER(v) {
		return false
	}
	if hexOnly(v) {
		return len(v) >= 16 && c&cDigit != 0 && c&(cUpper|cLower) != 0
	}
	if c&cDigit == 0 && (c&(cUpper|cLower) != cUpper|cLower) {
		return len(v) >= 16 && score(v) > 36
	}
	if wordParts(v) {
		return false
	}
	if len(v) < 12 {
		return score(v) > 48
	}
	return score(v) > 36
}

// publicDER recognises base64 public keys and certificates.
func publicDER(v string) bool {
	if len(v) < 40 || v[0] != 'M' {
		return false
	}
	for _, p := range [...]string{"MFkwEwYHKoZI", "MFYwEAYHKoZI", "MHYwEAYHKoZI", "MIGbMBAGByqG", "MIGfMA0GCSqG", "MIIBIjANBgkq", "MIICIjANBgkq", "MCowBQYDK2V"} {
		if strings.HasPrefix(v, p) {
			return true
		}
	}
	if len(v) >= 400 && strings.HasPrefix(v, "MII") {
		d := decode64(v[:40])
		return len(d) > 8 && d[0] == 0x30 && d[4] == 0x30 && d[5] == 0x82
	}
	return false
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if s[i] != '-' {
				return false
			}
		} else if class[s[i]]&cHex == 0 {
			return false
		}
	}
	return true
}

func allSame(s string) bool {
	for i := 1; i < len(s); i++ {
		if s[i] != s[0] {
			return false
		}
	}
	return true
}

func printable(b []byte) bool {
	for _, c := range b {
		if (c < 0x20 && c != '\n' && c != '\t' && c != '\r') || c >= 0x7f {
			return false
		}
	}
	return len(b) > 0
}

func decode64(s string) []byte {
	s = strings.TrimRight(s, "=")
	if len(s)%4 == 1 {
		s = s[:len(s)-1]
	}
	enc := base64.RawStdEncoding
	if strings.ContainsAny(s, "-_") {
		enc = base64.RawURLEncoding
	}
	b, err := enc.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}

func decodeHex(s string) []byte {
	if len(s)%2 == 1 {
		return nil
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}

// token examines the run s[i:j] of token characters for randomness.
func (sc *scanner) token(i, j int) {
	s := sc.s
	for _, x := range sc.safe { // look at what is around the parts that are known
		if x[1] > i && x[0] < j {
			if x[0] > i {
				sc.token(i, x[0])
			}
			p := x[1]
			for p < j && s[p] == '/' {
				p++
			}
			if p < j {
				sc.token(p, j)
			}
			return
		}
	}
	r := s[i:j]
	if len(r) < 9 {
		return
	}
	c := classesIn(r)
	if c&(cUpper|cLower) == 0 {
		if len(r) >= 14 && c&cDigit != 0 {
			sc.card(i, j)
		}
		return
	}
	if (len(r) == 9 || strings.IndexByte(r[4:min(9, len(r))], '-') >= 0) && strings.IndexByte(r, '-') > 0 && len(r) < 80 && sc.grouped(i, j) {
		return
	}
	if len(r) < 12 {
		return
	}
	end := j
	for end < len(s) && s[end] == '=' && end-j < 2 {
		end++
	}
	if sc.exempt(i, j) {
		return
	}
	if len(r) > 1024 {
		// Embedded data. Only what it decodes to can tell whether it is secret.
		sc.blob(i, j, end)
		return
	}
	mixed := c&(cUpper|cLower) == cUpper|cLower
	limit := 20 * 6
	assigned := i > 0 && (s[i-1] == '=' || s[i-1] == '"' || s[i-1] == '\'' || s[i-1] == '`' || s[i-1] == ':')
	switch {
	case len(r) >= 24:
		limit = 15 * 6
	case len(r) >= 16:
		limit = 14 * 6
	case !assigned || c&cDigit == 0:
		return
	default:
		limit = 22 * 6
	}
	if mixed {
		best, a, b := randomness(r, cost62)
		if best > limit && b-a >= 10 && !allHexParts(r[a:b]) {
			if strings.IndexByte(r[a:b], '/') >= 0 && strings.IndexByte(r[a:b], '+') < 0 && !randomPart(r[a:b]) {
				return
			}
			a, b = widen(r, a, b, i > 0 && strings.IndexByte("./:~@\\", s[i-1]) >= 0)
			if b-a >= 12 && !isUUID(r[a:b]) && !ordinal(r[a:b]) {
				if b == len(r) {
					b += end - j
				}
				if e := sc.tempPath(i+a, i+b); e > 0 {
					if e < j {
						sc.token(e, j)
					}
					return
				}
				if e := i + b; a == 0 && b >= 20 && sc.harmless(s[i:e]) {
					return
				}
				sc.join(i+a, i+b, "high-entropy")
				return
			}
		}
	}
	// Tokens of one letter case, part by part.
	for p := 0; p < len(r); {
		if !isAlnum(r[p]) {
			p++
			continue
		}
		q := p
		for q < len(r) && isAlnum(r[q]) {
			q++
		}
		sc.part(i, i+p, i+q, end)
		p = q
	}
}

// randomPart reports whether one part of a path is random by itself.
func randomPart(r string) bool {
	for r != "" {
		p := r
		if k := strings.IndexByte(r, '/'); k >= 0 {
			p, r = r[:k], r[k+1:]
		} else {
			r = ""
		}
		if len(p) >= 7 {
			if b, _, _ := randomness(p, cost62); b > 48 && !wordParts(p) {
				return true
			}
		}
	}
	return false
}

// wordParts reports whether every part of a hyphenated name is a word or number.
func wordParts(p string) bool {
	n := 0
	for a := 0; a < len(p); {
		b := a
		for b < len(p) && isAlnum(p[b]) {
			b++
		}
		w := p[a:b]
		if c := classesIn(w); b-a > 5 && score(w) > 36 || b-a > 2 && c&cDigit != 0 && c&(cUpper|cLower) != 0 && (b-a > 4 || class[w[len(w)-1]]&cDigit == 0) {
			return false
		}
		if b > a {
			n++
		}
		a = b + 1
	}
	return n > 1
}

// tempPath recognises the random names systems give to temporary folders. When s[a:b]
// starts in one, it returns where that name ends, else 0:
//
//	/var/folders/td/<random>/T/<name>, /tmp/<name>, /tmp/claude-501/<anything>, ...\Temp\<name>
func (sc *scanner) tempPath(a, b int) int {
	s := sc.s
	p := a
	for p > 0 && a-p < 300 && class[s[p-1]]&cBreak == 0 && strings.IndexByte("=,;()<>|", s[p-1]) < 0 {
		p--
	}
	for _, x := range sc.safe { // nothing in the project is a temporary name
		if x[1] <= a && x[0] >= p {
			return 0
		}
	}
	var buf [600]byte
	if b-p > len(buf) {
		b = p + len(buf)
	}
	l := string(lowerInto(buf[:0], s[p:b]))
	if k := strings.Index(l, "://"); k >= 0 && !strings.HasSuffix(l[:k], "file") {
		return 0
	}
	sep := func(c byte) bool { return c == '/' || c == '\\' }
	// skip returns the end of the n-th part after k.
	skip := func(k, n int) int {
		for ; n > 0 && k < len(l); n-- {
			for k < len(l) && sep(l[k]) {
				k++
			}
			for k < len(l) && !sep(l[k]) {
				k++
			}
		}
		return k
	}
	end := 0
	if k := strings.Index(l, "/var/folders/"); k >= 0 {
		k = skip(k+13, 2)
		if strings.HasPrefix(l[k:], "/t/") || strings.HasPrefix(l[k:], "/c/") || strings.HasPrefix(l[k:], "/x/") {
			k = skip(k, 2)
		}
		end = k
	}
	for _, m := range [...]string{"/tmp/", "\\temp\\", "/temp/"} {
		if k := strings.Index(l, m); k >= 0 {
			k += len(m)
			if q := skip(k, 1); q > end && (longestPart(l[k:q]) <= 16 || strings.HasPrefix(strings.TrimLeft(l[k:q], "/\\"), "claude")) {
				end = q
			}
			for k < len(l) && sep(l[k]) {
				k++
			}
			if strings.HasPrefix(l[k:], "claude") {
				end = len(l)
			}
		}
	}
	if p+end <= a {
		return 0
	}
	return p + end
}

// longestPart returns the length of the longest run of letters and digits in s.
func longestPart(s string) (n int) {
	for a := 0; a < len(s); a++ {
		b := a
		for b < len(s) && isAlnum(s[b]) {
			b++
		}
		n = max(n, b-a)
		a = b
	}
	return
}

// allHexParts reports whether s is lower or upper case hex groups (a uuid, a name with a
// commit id): those are judged part by part.
func allHexParts(s string) bool {
	for i := 0; i < len(s); i++ {
		if class[s[i]]&cHex == 0 && s[i] != '-' && s[i] != '_' {
			return false
		}
	}
	return true
}

// ordinal reports whether s is a sequence like ABCDEFG or 0123456789abcdef.
func ordinal(s string) bool {
	step := 0
	if distinct(s) < 7 {
		return true
	}
	for i := 1; i < len(s); i++ {
		if d := int(s[i]) - int(s[i-1]); d == 1 || d == 0 {
			step++
		}
	}
	return step*2 > len(s)
}

// distinct counts the different characters in s.
func distinct(s string) int {
	var seen [2]uint64
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i] & 127
		if seen[c>>6]&(1<<(c&63)) == 0 {
			seen[c>>6] |= 1 << (c & 63)
			n++
		}
	}
	return n
}

func (sc *scanner) part(run, a, b, runEnd int) {
	s := sc.s
	hex0x := b-a > 2 && s[a] == '0' && s[a+1]|0x20 == 'x'
	if hex0x {
		a += 2
	}
	p := s[a:b]
	if len(p) < 16 {
		return
	}
	c := classesIn(p)
	if c&(cUpper|cLower) == 0 || ordinal(p) {
		return
	}
	if hexOnly(p) {
		if c&cDigit == 0 || len(p) < 20 || a > 0 && s[a-1] == '-' && b < len(s) && s[b] == '-' {
			return
		}
		if len(p) > 200 {
			sc.blob(a, b, b)
			return
		}
		best, _, _ := randomness(p, cost16)
		if best < len(p)*2 && (len(p) < 32 || distinct(p) < 9) {
			return
		}
		if d := decodeHex(p); printable(d) {
			sc.add(a, b, "encoded", true)
			return
		}
		if hex0x {
			if len(p) != 64 { // constants and public addresses, not a 32 byte key
				return
			}
		} else if sc.isDigest(a, b) {
			return
		} else if len(p) < 32 && !(run < a && s[a-1] == '_') {
			return
		}
		sc.join(a, b, "hex-key")
		return
	}
	limit := 15 * 6
	if c&cDigit == 0 {
		limit = 19 * 6 // letters only: acronyms and foreign words come close
	}
	if len(p) < 20 {
		limit += 3 * 6
	}
	best, x, y := randomness(p, alphabetCost(c))
	if best < limit || y-x < 12 {
		return
	}
	if sc.tempPath(a, b) > 0 {
		return
	}
	if b == runEnd || runEnd-b <= 2 {
		b = runEnd
	}
	sc.join(a, b, "high-entropy")
}

// widen grows the random stretch r[a:b] to whole parts, and to the whole run when that
// looks like one base64 value rather than a path.
func widen(r string, a, b int, path bool) (int, int) {
	slash := strings.IndexByte(r, '/') >= 0
	if !path && slash && r[0] != '/' && len(r)%4 == 0 && len(r) >= 20 || strings.IndexByte(r, '+') >= 0 {
		return 0, len(r)
	}
	for a > 0 && r[a-1] != '/' {
		a--
	}
	for b < len(r) && r[b] != '/' {
		b++
	}
	if slash {
		// Take in neighbours that are random too short to tell.
		for b < len(r) {
			q := b + 1
			for q < len(r) && r[q] != '/' {
				q++
			}
			if wordy(r[b+1:q]) || score(r[b+1:q]) < 5*(q-b-1) {
				break
			}
			b = q
		}
		for k := strings.IndexByte(r[a:b], '/'); k > 0 && b-a-k > 16 && letters(r[a:a+k]) && ordinary(r[a:a+k]); k = strings.IndexByte(r[a:b], '/') {
			a += k + 1 // folders in front
		}
	}
	return a, b
}

// join adds a random token, with the parts tied to it by dots or a leading number, as in
// Discord, Telegram or JWT-like tokens.
func (sc *scanner) join(a, b int, kind string) {
	s := sc.s
	for a >= 5 && s[a-1] == '.' {
		p := a - 1
		for p > 0 && class[s[p-1]]&cIdent != 0 && a-p < 200 {
			p--
		}
		w := s[p : a-1]
		if len(w) < 2 || wordy(w) || classesIn(w)&(cUpper|cLower) == 0 {
			break
		}
		a = p
	}
	if a >= 7 && s[a-1] == ':' && class[s[a-2]]&cDigit != 0 {
		p := a - 1
		for p > 0 && class[s[p-1]]&cDigit != 0 && a-p < 20 {
			p--
		}
		if a-p >= 7 && (p == 0 || !isAlnum(s[p-1]) || p >= 3 && s[p-3:p] == "bot") {
			a = p
		}
	}
	for b+3 < len(s) && s[b] == '.' {
		q := b + 1
		for q < len(s) && class[s[q]]&cIdent != 0 && q-b < 1024 {
			q++
		}
		w := s[b+1 : q]
		if len(w) < 3 || wordy(w) || len(w) < 6 && score(w) < 5*len(w) {
			break
		}
		b = q
	}
	sc.add(a, b, kind, true)
}

// wordy reports whether s reads as words, names or numbers rather than as a secret.
func wordy(s string) bool {
	c := classesIn(s)
	if c&(cUpper|cLower) == 0 {
		return true
	}
	if c&cDigit != 0 && len(s) < 8 {
		return score(s) < 5*len(s)
	}
	return score(s) < 40
}

// harmless reports whether a base64 looking token decodes to plain text without secrets.
func (sc *scanner) harmless(t string) bool {
	d := decode64(t)
	if len(d) < 12 || !printable(d) || sc.depth > 2 {
		return false
	}
	if n := strings.Count(string(d), " "); n*12 < len(d) {
		return false
	}
	sub := scanner{s: string(d), depth: sc.depth + 1}
	sub.scan()
	return len(sub.spans) == 0
}

// blob looks inside a long base64 or hex run.
func (sc *scanner) blob(i, j, end int) {
	if sc.depth > 1 {
		return
	}
	r := sc.s[i:j]
	var d []byte
	if hexOnly(r) {
		d = decodeHex(r)
	} else {
		d = decode64(r)
	}
	if len(d) == 0 {
		return
	}
	if privateDER(d) {
		sc.add(i, end, "private-key", true)
		return
	}
	head := d
	if len(head) > 512 {
		head = head[:512]
	}
	if !printable(head) {
		return
	}
	sub := scanner{s: string(d), depth: sc.depth + 1}
	sub.scan()
	if len(sub.spans) == 0 {
		return
	}
	sp := span{s: i, e: end, kind: "encoded"}
	for _, x := range sub.spans {
		if x.global {
			sp.more = append(sp.more, x.value(sub.s))
		}
	}
	sc.spans = append(sc.spans, sp)
}

// wrapped handles base64 or hex data broken into lines of equal length, from the first
// line s[i:j]. It returns the end of the data, or 0 when this is not such a block.
func (sc *scanner) wrapped(i, j int) int {
	s := sc.s
	w := j - i
	ls := i
	for ls > 0 && i-ls < 40 && (s[ls-1] == ' ' || s[ls-1] == '\t') {
		ls--
	}
	if ls > 0 && s[ls-1] != '\n' {
		return 0
	}
	lines, end := 0, i
	var b strings.Builder
	for p := i; p < len(s); {
		q := p
		for q < len(s) && q-p <= w && (class[s[q]]&cTok != 0 || s[q] == '=') {
			q++
		}
		if q-p > w || q == p || q < len(s) && s[q] != '\n' && s[q] != '\r' {
			break
		}
		b.WriteString(s[p:q])
		end = q
		lines++
		if q-p < w {
			break
		}
		for q < len(s) && s[q] <= ' ' {
			q++
		}
		p = q
	}
	if lines < 5 {
		return 0
	}
	t := b.String()
	var d []byte
	if hexOnly(t) {
		d = decodeHex(t)
	} else {
		d = decode64(t)
	}
	if privateDER(d) || strings.HasPrefix(string(d), "openssh-key-v1") {
		sc.add(i, end, "private-key", true)
		return end
	}
	if sc.depth < 2 && len(d) > 0 && printable(d[:min(len(d), 512)]) {
		sub := scanner{s: string(d), depth: sc.depth + 1}
		sub.scan()
		if len(sub.spans) > 0 {
			sc.add(i, end, "encoded", true)
		}
	}
	return end
}

// privateDER recognises an unencrypted PKCS#1, PKCS#8 or SEC1 private key.
func privateDER(d []byte) bool {
	if len(d) < 40 || d[0] != 0x30 {
		return false
	}
	p := 2
	if d[1]&0x80 != 0 {
		p += int(d[1] & 0x7f)
	}
	return p < 8 && d[p] == 2 && d[p+1] == 1 && d[p+2] <= 1 && (d[p+3] == 0x30 || d[p+3] == 2 || d[p+3] == 4)
}

// publicID recognises the ids this very tool chain prints everywhere.
func publicID(r string) bool {
	if len(r) < 20 || len(r) > 48 {
		return false
	}
	for _, p := range [...]string{"toolu_01", "srvtoolu_01", "msg_01", "req_01", "session_01", "env_01", "trig_01", "cse_01", "toolu_bdrk_01", "msg_bdrk_01"} {
		if strings.HasPrefix(r, p) && len(r) < len(p)+30 && strings.IndexByte(r[len(p):], '_') < 0 && strings.IndexByte(r[len(p):], '-') < 0 {
			return true
		}
	}
	return false
}

// exempt reports whether the run is public by its form: an integrity digest, a public
// key, embedded media.
func (sc *scanner) exempt(i, j int) bool {
	s := sc.s
	r := s[i:j]
	if len(r) >= 36 && isUUID(r[len(r)-36:]) && sc.capability(i, j) {
		sc.add(j-36, j, "url-credential", true)
		return true
	}
	if isUUID(r) || publicDER(r) {
		return true
	}
	if strings.HasPrefix(r, "AAAAB3NzaC1") || strings.HasPrefix(r, "AAAAC3NzaC1") || strings.HasPrefix(r, "AAAAE2VjZHNh") {
		return true
	}
	if len(r) > 12 && len(r) < 200 && (r[0]|0x20) == 's' {
		if k := digestName(r); k > 0 && k < len(r) && (r[k] == '-' || r[k] == '/' || r[k] == '_') {
			return true
		}
	}
	if publicID(r[strings.LastIndexByte(r, '/')+1:]) {
		return true
	}
	if i < 3 {
		return false
	}
	if len(r) == 40 && hexOnly(r) {
		if s[i-1] == '@' { // uses: actions/checkout@<commit>
			return true
		}
		if l := s[lineBefore(s, i):i]; s[i-1] == ' ' && len(l) < 120 && l[0] == ':' && (strings.HasPrefix(l, ":100") || strings.HasPrefix(l, ":000") || strings.HasPrefix(l, ":120") || strings.HasPrefix(l, ":160")) { // git diff --raw
			return true
		}
	}
	if len(r) >= 43 && len(r) <= 66 && (s[i-1] == ' ' || s[i-1] == '=' || s[i-1] == ':' || s[i-1] == '"') {
		l := strings.TrimRight(s[max(0, i-24):i], " :=\"'")
		if strings.HasSuffix(l, "ublicKey") || strings.HasSuffix(l, "ublic key") || strings.HasSuffix(l, "public_key") || r[0] == '0' && r[1] == 'x' && (strings.HasSuffix(l, "Hash") || strings.HasSuffix(l, "hash") || strings.HasSuffix(l, "txid")) {
			return true
		}
	}
	switch s[i-1] {
	case ':', '=', '-':
		p := i - 1
		q := p
		for q > 0 && isAlnum(s[q-1]) && p-q < 12 {
			q--
		}
		w := s[q:p]
		if strings.Contains(lowerOf(s[max(0, q-32):q]), "signature") { // X-Hub-Signature-256: sha256=
			return false
		}
		if w == "h1" || digestName(w) == len(w) && len(w) > 0 || strings.EqualFold(w, "md5") {
			return true
		}
	case ',':
		if i >= 8 && s[i-8:i-1] == ";base64" {
			if mediaURI(s[max(0, i-60) : i-8]) {
				return true
			}
			if d := decode64(r); printable(d) && sc.depth < 2 {
				sub := scanner{s: string(d), depth: sc.depth + 1}
				sub.scan()
				return len(sub.spans) == 0
			}
		}
	}
	return false
}

// capability reports whether the uuid that ends the run s[i:j] is in a URL that works for
// whoever knows it: a webhook, a ping address, a reset or invitation link.
func (sc *scanner) capability(i, j int) bool {
	s := sc.s
	a := i
	for a > 0 && i-a < 200 && class[s[a-1]]&cBreak == 0 {
		a--
	}
	u := lowerOf(s[a : j-36])
	if !strings.Contains(u, "://") {
		return false
	}
	for _, w := range [...]string{"hc-ping", "webhook", "/hook", "heartbeat", "invite", "invitation", "reset", "verify", "magic", "confirm", "unsubscribe", "activate", "secret", "token=", "token/", "onetime", "one-time", "/ping/", "share/"} {
		if strings.Contains(u, w) {
			return true
		}
	}
	return false
}

func mediaURI(s string) bool {
	k := strings.LastIndex(s, "data:")
	if k < 0 {
		return false
	}
	s = s[k+5:]
	return strings.HasPrefix(s, "image/") || strings.HasPrefix(s, "font/") || strings.HasPrefix(s, "audio/") ||
		strings.HasPrefix(s, "video/") || strings.HasPrefix(s, "application/font") || strings.HasPrefix(s, "application/x-font") ||
		strings.HasPrefix(s, "application/wasm")
}

// digestName returns the length of a leading sha1, sha256, SHA512 ... or 0.
func digestName(s string) int {
	if len(s) < 4 || !strings.EqualFold(s[:3], "sha") {
		return 0
	}
	k := 3
	for k < len(s) && k < 6 && class[s[k]]&cDigit != 0 {
		k++
	}
	if k == 3 {
		return 0
	}
	return k
}

// isDigest reports whether the hex s[a:b] is an object id or checksum by what surrounds it.
func (sc *scanner) isDigest(a, b int) bool {
	s := sc.s
	n := b - a
	if (sc.git && n == 40 || sc.digest) && sc.ownLine(a, b) {
		return true
	}
	switch n {
	case 32, 40, 56, 64, 96, 128:
	case 38, 62: // .git/objects/ab/<rest>
	default:
		if n > 32 {
			return false
		}
	}
	// A file name made of a digest, but not a part of a URL.
	if a > 0 && s[a-1] == '/' {
		p := a - 1
		for p > 0 && a-p < 200 && class[s[p-1]]&cBreak == 0 {
			p--
		}
		if !strings.Contains(s[p:a], "://") && !strings.Contains(s[p:a], "www.") {
			return !hot(s[max(p, a-60):a]) && !after(s, b, ".key") && !after(s, b, ".pem") && !after(s, b, ".secret") && !after(s, b, ".token")
		}
		return strings.Contains(s[p:a], "/commit") || strings.Contains(s[p:a], "/blob/") || strings.Contains(s[p:a], "/tree/") ||
			strings.Contains(s[p:a], "github") && strings.Contains(s[p:a], "/raw") || strings.Contains(s[p:a], "codeload.")
	}
	// "digest  file" as sha256sum prints it.
	if b+3 < len(s) && s[b] == ' ' && (s[b+1] == ' ' || s[b+1] == '*') && class[s[b+2]]&cBreak == 0 && (a == 0 || s[a-1] == '\n') {
		return true
	}
	if b < len(s) && s[b] == '.' && b+2 < len(s) && class[s[b+1]]&cLower != 0 && n == 32 { // cache file
		return a > 0 && s[a-1] == '.'
	}
	p := a
	for p > 0 && a-p < 40 && s[p-1] != '\n' {
		p--
	}
	if k := strings.LastIndexAny(s[p:a], ";|&"); k >= 0 { // of another command
		p += k + 1
	}
	return digestWord(s[p:a]) || n == 40 && b < len(s) && (strings.HasPrefix(s[b:], " refs/") || strings.HasPrefix(s[b:], "\trefs/") || strings.HasPrefix(s[b:], "\tHEAD"))
}

// ownLine reports whether s[a:b] stands where git and checksum tools print an id: at the
// start of a line, after "= " or right behind a git command.
func (sc *scanner) ownLine(a, b int) bool {
	s := sc.s
	if b < len(s) && strings.IndexByte(" \t\r\n:)-", s[b]) < 0 {
		return false
	}
	p := a
	for p > 0 && strings.IndexByte(" ^*+|/\\-<>'\"", s[p-1]) >= 0 && a-p < 8 {
		p--
	}
	if p == 0 || s[p-1] == '\n' || s[p-1] == '=' && s[a-1] == ' ' && sc.digest {
		return true
	}
	if sc.git {
		for p = a; p > 0 && a-p < 400 && strings.IndexByte("\n;|&", s[p-1]) < 0; {
			p--
		}
		return strings.HasPrefix(strings.TrimLeft(s[p:a], " ("), "git ")
	}
	return false
}

// digestWord looks for a word that announces a public hash.
func digestWord(s string) bool {
	var buf [48]byte
	l := lowerInto(buf[:0], s)
	t := string(l)
	if strings.Contains(t, "cache") {
		return true
	}
	if strings.Contains(t, "secret") || strings.Contains(t, "signature") || strings.Contains(t, "token") || strings.Contains(t, "pass") || strings.Contains(t, "key") || strings.Contains(t, "auth") {
		return false
	}
	for _, w := range [...]string{"sha", "md5", "hash", "digest", "checksum", "integrity", "commit", "rev", "tree", "parent", "blob", "object",
		"etag", "merge", "head", "fingerprint", "oid", "blake", "ripemd", "crc", "ref", "resolved", "git ", "#"} {
		if strings.Contains(t, w) {
			return true
		}
	}
	return false
}

func lowerInto(dst []byte, s string) []byte {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c |= 0x20
		}
		dst = append(dst, c)
	}
	return dst
}

// Rules lists the kinds of secret and how each is recognised.
func Rules() []string {
	seen := map[string]bool{}
	var out []string
	add := func(kind, text string) {
		if !seen[kind] {
			seen[kind] = true
			out = append(out, kind+": "+text)
		}
	}
	add("password", "value of a password name, flag, prompt or phrase; strings with letters, digits and punctuation mixed as in passwords")
	add("token", "value of a token, bearer or JWT name, flag or header")
	add("api-key", "value of a name ending in key, when it looks random")
	add("secret", "value of a secret or credential name; anything given to a secret store command")
	add("auth", "Authorization header")
	add("basic-auth", "HTTP basic credentials in base64")
	add("cookie", "cookie and session values")
	add("signature", "signature values, as in signed URLs")
	add("url-password", "password in scheme://user:password@host")
	add("url-credential", "token in scheme://token@host")
	add("private-key", "body of PEM, OpenSSH, PGP and unencrypted DER private keys")
	add("password-hash", "crypt, bcrypt, argon2, LDAP password hashes")
	add("k8s-secret", "every value in a Kubernetes Secret")
	add("seed-phrase", "twelve or more BIP39 words in a row")
	add("card-number", "payment card number with a valid check digit, and the code behind it")
	add("license-key", "license keys, product keys and recovery codes: groups of letters and digits")
	add("known", "value of a secret environment variable or .env entry")
	add("encoded", "base64 or hex that decodes to text holding a secret")
	add("high-entropy", "random-looking token without context")
	add("hex-key", "random hex of key length that is not a digest or object id")
	for _, p := range prefixes {
		add(p.kind, "vendor format, as in "+strings.TrimSpace(p.s)+"...")
	}
	return out
}
