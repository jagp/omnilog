package redact

import (
	"net/url"
	"strings"
)

// span is a part of the text to replace.
type span struct {
	s, e   int
	kind   string
	val    string   // the secret, when it is not just the text of the span
	id     string   // its fingerprint, when already known
	more   []string // further values to learn from it
	global bool     // worth replacing wherever else it appears
}

func (x *span) value(s string) string {
	if x.val != "" {
		return x.val
	}
	return s[x.s:x.e]
}

type scanner struct {
	s           string
	spans       []span
	depth       int
	lite        bool // binary data: formats and key blocks only
	git, digest bool
	code        int8 // 0 not yet known, 1 source code, -1 not
	keyDone     int  // context words before this are dealt with
	cmdDone     int  // command lines before this are dealt with
	urlDone     int
	symDone     int
}

func (sc *scanner) add(s, e int, kind string, global bool) {
	if e > s {
		sc.spans = append(sc.spans, span{s: s, e: e, kind: kind, global: global})
	}
}

// triggers are three letters from every word that can announce a secret or name a tool
// that takes one, chosen to be rare in other words. '-' and 'm' count as the same letter.
const triggers = "pas pwd psw sec key tok aut cre coo ses sig pin otp cvv cvc jwt mfa bea asi mne cov " +
	"sen nnw ras two aro lav otd mdp mmu tif lic " + // senha kennwort contrasena wachtwoord parola clave motdepasse, community, identified, licence
	"cur sql iad smc ssh cke odm lda nss zip ngo smb tpa sud chp vau rad rmo abb wpa bcp ipm elm az` twi cra sko gct snm xh` ttp osq inf rar "

// scan fills sc.spans, in one pass over the text and a few rare extra ones.
func (sc *scanner) scan() {
	initTables()
	s := sc.s
	n := len(s)
	var roll uint32
	for i := 0; i < n; {
		cl := class[s[i]]
		if cl&cTok == 0 {
			roll = roll<<5 | uint32(s[i]&31)
			if cl&cStop != 0 {
				if e := sc.stop(i); e > i {
					i = e
					roll = 0
					continue
				}
			}
			i++
			continue
		}
		j := i
		if sc.lite {
			for j < n && class[s[j]]&cTok != 0 {
				j++
			}
		} else {
			for j < n && class[s[j]]&cTok != 0 {
				roll = roll<<5 | uint32(s[j]&31)
				if k := roll & 0x7fff; trigram[k>>6]&(1<<(k&63)) != 0 {
					sc.word(max(j-2, 0))
				}
				j++
			}
			if j < n && (s[j] == '=' || s[j] == ':' || s[j] == '"' || s[j] == '\'') && j-i >= 2 && s[j-1]|0x20 == 'w' && s[j-2]|0x20 == 'p' {
				sc.word(j - 2)
			}
		}
		if j-i >= 10 {
			if e := sc.run(i, j); e > j {
				j = e
				roll = 0
			}
		}
		i = j
	}
	if !sc.lite && sc.depth < 3 {
		sc.joined()
		sc.phrases()
		sc.pgpass()
		sc.kubeSecrets()
	}
}

// run looks at the token characters s[i:j]. It returns how far the text is dealt with.
func (sc *scanner) run(i, j int) int {
	s := sc.s
	if s[i] == '-' && j-i >= 5 {
		if k := strings.Index(s[i:min(j, i+80)], "----"); k >= 0 {
			p := i + k
			for p < j && s[p] == '-' {
				p++
			}
			if p < len(s) && s[p] == ' ' {
				p++
			}
			if strings.HasPrefix(s[p:], "BEGIN ") && p >= i+k+4 {
				return sc.keyBlock(p + 6 - len("-----BEGIN "))
			}
		}
	}
	if j-i >= 48 && j < len(s) && (s[j] == '\n' || s[j] == '\r') {
		if e := sc.wrapped(i, j); e > 0 {
			return e
		}
	}
	for p := i; p < j-6; {
		if len(prefixAt[s[p]]) > 0 {
			if e := sc.format(p, j); e > 0 {
				return e
			}
		}
		// Next part.
		for p < j && isAlnum(s[p]) {
			p++
		}
		for p < j && !isAlnum(s[p]) {
			p++
		}
	}
	if !sc.lite {
		sc.token(i, j)
	}
	return j
}

// stop handles punctuation that starts something. It returns where to go on, or 0.
func (sc *scanner) stop(i int) int {
	s := sc.s
	switch c := s[i]; c {
	case '[':
		return placeholderEnd(s, i)
	case ':':
		if i+3 < len(s) && s[i+1] == '/' && s[i+2] == '/' && i >= sc.urlDone {
			sc.url(i)
		}
		return 0
	case '$':
		if e := sc.crypt(i); e > 0 {
			return e
		}
	case '{':
		if i+8 < len(s) && (strings.HasPrefix(s[i:], "{SHA}") || strings.HasPrefix(s[i:], "{SSHA") || strings.HasPrefix(s[i:], "{SMD5}")) {
			j := i + strings.IndexByte(s[i:i+9]+"}", '}') + 1
			k := j
			for k < len(s) && (class[s[k]]&cTok != 0 || s[k] == '=') {
				k++
			}
			if k-j >= 20 {
				sc.add(j, k, "password-hash", true)
				return k
			}
		}
		return 0
	case 0xe5, 0xe3, 0xd0:
		if !sc.lite {
			for _, w := range [...]string{"密码", "密碼", "口令", "密钥", "パスワード", "пароль", "Пароль"} {
				if strings.HasPrefix(s[i:], w) {
					sc.key(i, i+len(w), clsPassword, "password")
					break
				}
			}
		}
		return 0
	}
	if !sc.lite && i >= sc.symDone && (i > 0 && isAlnum(s[i-1]) || i+1 < len(s) && isAlnum(s[i+1])) {
		sc.symbols(i)
	}
	return 0
}

// url redacts the credentials in scheme://user:password@host.
func (sc *scanner) url(i int) {
	s := sc.s
	a := i + 3
	at, slash := -1, -1
	e := a
	for ; e < len(s) && e-a < 1024; e++ {
		c := s[e]
		if c == '@' {
			at = e
			if slash >= 0 {
				break
			}
		}
		if (c == '/' || c == '?' || c == '#') && slash < 0 {
			slash = e
			if at >= 0 {
				break
			}
		}
		if class[c]&cBreak != 0 || c == '<' && e > a+1 || c == '>' && !strings.Contains(s[a:e], "<") {
			break
		}
		if c == '$' && e+1 < len(s) && s[e+1] == '(' || c == ')' || c == ',' && at >= 0 && slash < 0 && strings.IndexByte(s[a:at], ':') < 0 {
			break
		}
	}
	sc.urlDone = e
	if at < 0 {
		return
	}
	user := s[a:at]
	colon := strings.IndexByte(user, ':')
	if slash >= 0 && slash < at { // a raw / ? # in the password, or an @ in the path
		if colon < 0 || a+colon > slash {
			return
		}
		p := s[a+colon+1 : slash]
		if p == "" || class[p[0]]&cDigit != 0 && classesIn(p)&(cUpper|cLower) == 0 && len(p) <= 5 {
			return
		}
	}
	if colon < 0 {
		if sc.lite || len(user) < 8 || isRef(user, 0) || isUUID(user) && !strings.HasPrefix(s[i:], "://") {
			return
		}
		if t := strings.TrimSuffix(user, "="); weakRandom(t) || isUUID(user) || len(t) >= 20 && !wordy(t) {
			sc.add(a, at, "url-credential", true)
		}
		return
	}
	name, pw := user[:colon], user[colon+1:]
	if len(name) >= 16 && weakRandom(name) && !isRef(name, 0) {
		sc.add(a, a+colon, "url-credential", true)
	}
	if len(pw) < 2 || isRef(pw, 0) || isRef(name, 0) && wordy(pw) {
		return
	}
	switch strings.ToLower(pw) {
	case "password", "pass", "passwd", "pwd", "pw", "xxx", "xxxx", "xxxxx", "token", "secret", "port":
		return
	}
	if strings.IndexByte(name, '/') >= 0 || strings.Contains(pw, phOpen) {
		return
	}
	// In source code, Sprintf patterns and doc comments.
	if strings.IndexByte(pw, '%') == 0 && len(pw) == 2 || strings.HasPrefix(pw, "&lt;") {
		return
	}
	sp := span{s: a + colon + 1, e: at, kind: "url-password", global: true}
	if strings.IndexByte(pw, '%') >= 0 {
		if u, err := url.PathUnescape(pw); err == nil && u != pw && len(u) >= 6 {
			sp.more = []string{u}
		}
	}
	sc.spans = append(sc.spans, sp)
}

// symbols looks at a stretch with punctuation inside, such as aK9#mP2$vL5, that nothing
// around it explains.
func (sc *scanner) symbols(i int) {
	s := sc.s
	ok := func(c byte) bool {
		return class[c]&(cAlnum|cSym) != 0 || c == '-' || c == '_' || c == '+' || c == '=' || c == '.' || c == '~'
	}
	a, b := i, i+1
	for a > 0 && i-a < 72 && ok(s[a-1]) {
		a--
	}
	for b < len(s) && b-i < 72 && ok(s[b]) {
		b++
	}
	sc.symDone = b
	if b-a > 72 || b-a < 8 {
		return
	}
	if k := strings.IndexByte(s[a:b], '='); k > 0 && k < b-a-8 && class[classAt(s, a)]&cAlnum != 0 { // NAME=value
		ident := true
		for _, c := range []byte(s[a : a+k]) {
			ident = ident && class[c]&cIdent != 0
		}
		if ident {
			a += k + 1
		}
	}
	for b > a && (s[b-1] == '.' || s[b-1] == '=' && b-a < 20) {
		b--
	}
	left := a == 0 || class[s[a-1]]&cBreak != 0 || strings.IndexByte("=:,(>", s[a-1]) >= 0
	right := b == len(s) || class[s[b]]&cBreak != 0 || strings.IndexByte(",;)<.\\", s[b]) >= 0
	if left && right && s[a] != '-' && strongPassword(s[a:b]) && (!sc.isCode() || inString(s, a)) {
		sc.add(a, b, "password", true)
	}
}

func classAt(s string, i int) byte { return s[i] }

// strongPassword recognises what password rules make people type: both letter cases,
// digits and punctuation, mixed.
func strongPassword(v string) bool {
	if len(v) < 9 {
		return false
	}
	c := classesIn(v)
	if c&(cUpper|cLower|cDigit) != cUpper|cLower|cDigit {
		return false
	}
	syms, kinds, turns, mask := 0, 0, 0, uint64(0)
	prev := uint16(0)
	inner := 0
	for i := 0; i < len(v); i++ {
		k := class[v[i]] & (cUpper | cLower | cDigit)
		if k == 0 {
			if class[v[i]]&cSym != 0 {
				syms++
				if mask&(1<<(v[i]&63)) == 0 {
					kinds++
					mask |= 1 << (v[i] & 63)
				}
				if i > 0 && i < len(v)-1 {
					inner++
				}
			}
		}
		if k != prev && i > 0 {
			turns++
		}
		prev = k
	}
	if syms == 0 {
		return false
	}
	if strings.IndexByte(v, '@') >= 0 { // mail addresses, name@version
		if k := strings.LastIndexByte(v, '@'); kinds == 1 && strings.IndexByte(v[k:], '.') > 0 || syms == 1 && k > 0 && wordy(v[:k]) && wordy(v[k+1:]) && k < len(v)-4 {
			return false
		}
	}
	switch v[0] {
	case '$', '%', '&', '*', '^', '?':
		if kinds < 3 {
			return false
		}
	}
	for i := 0; i+1 < len(v); i++ { // ${x}, %d, &name=, printf and shell
		if (v[i] == '&' || v[i] == '?') && strings.IndexByte(v[i:], '=') > 0 && kinds < 3 {
			return false
		}
		if v[i] == '%' && class[v[i+1]]&cHex != 0 && i+2 < len(v) && class[v[i+2]]&cHex != 0 && kinds == 1 {
			return false
		}
	}
	if kinds >= 2 && turns*3 >= len(v) {
		return true
	}
	// Word, digits, final punctuation: Summer2024!
	last := v[len(v)-1]
	if inner == 0 && (last == '!' || last == '#' || last == '@' || last == '$' || last == '%' || last == '*') && strings.IndexAny(v, "=.") < 0 {
		return class[v[len(v)-2]]&cDigit != 0
	}
	return syms <= 3 && turns*2 >= len(v) && strings.IndexAny(v, "=") < 0
}

// joined finds secrets that quoting or concatenation splits in two: "sk-""abc",
// 'sk-' + 'abc', s"k-"abc, a backslash at the end of a line.
func (sc *scanner) joined() {
	s := sc.s
	command := len(s) <= 1<<14
	var starts, ends []int // each join removes s[starts[k]:ends[k]]
	tok := func(i int) bool { return i >= 0 && i < len(s) && (class[s[i]]&cTok != 0 || s[i] == '=' || s[i] == '.') }
	flush := func() {
		if len(starts) == 0 {
			return
		}
		sc.window(starts, ends)
		starts, ends = starts[:0], ends[:0]
	}
	done := 0
	for i := 0; i < len(s); {
		var k int
		if command {
			k = strings.IndexAny(s[i:], "\"'\\")
		} else {
			k = indexQuote(s[i:])
		}
		if k < 0 {
			break
		}
		i += k
		if i < done {
			i = done
			continue
		}
		e := joinEnd(s, i, command)
		if e == 0 || !tok(i-1) || !tok(e) {
			i++
			continue
		}
		if n := len(starts); n > 0 && (i-ends[n-1] > 160 || n > 400) {
			flush()
		}
		starts, ends = append(starts, i), append(ends, e)
		done = e
		i = e
	}
	flush()
}

func indexQuote(s string) int {
	a := strings.IndexByte(s, '"')
	if a >= 0 {
		s = s[:a]
	}
	if b := strings.IndexByte(s, '\''); b >= 0 {
		return b
	}
	return a
}

// joinEnd returns the end of a join that starts at i, or 0.
func joinEnd(s string, i int, command bool) int {
	c := s[i]
	if c == '\\' {
		if strings.HasPrefix(s[i:], "\\\n") {
			return i + 2
		}
		if strings.HasPrefix(s[i:], "\\\r\n") {
			return i + 3
		}
		return 0
	}
	j := i + 1
	if j < len(s) && (s[j] == '"' || s[j] == '\'') {
		return j + 1
	}
	k := j
	for k < len(s) && k-j < 40 && s[k] <= ' ' {
		k++
	}
	if k < len(s) && (s[k] == '+' || s[k] == '.' || s[k] == '&' || s[k] == '~') || k > j && k < len(s) && (s[k] == '"' || s[k] == '\'') && strings.IndexByte(s[j:k], '\n') >= 0 {
		if s[k] != '"' && s[k] != '\'' {
			k++
			for k < len(s) && k-j < 80 && (s[k] <= ' ') {
				k++
			}
		}
		if k < len(s) && (s[k] == '"' || s[k] == '\'') {
			return k + 1
		}
		return 0
	}
	if command {
		return j
	}
	return 0
}

// window scans the text around some joins with the joins taken out.
func (sc *scanner) window(starts, ends []int) {
	s := sc.s
	a := max(0, starts[0]-100)
	for x := starts[0] - 1; x > a; x-- {
		if s[x] == '\n' {
			a = x + 1
		}
	}
	z := min(len(s), ends[len(ends)-1]+120)
	var b strings.Builder
	var pos []int // pos[k]: where the k-th kept piece starts in the text and in b
	at := a
	for k := range starts {
		if starts[k] > at {
			pos = append(pos, b.Len(), at)
			b.WriteString(s[at:starts[k]])
		}
		at = ends[k]
	}
	pos = append(pos, b.Len(), at)
	b.WriteString(s[at:z])
	t := b.String()
	sub := scanner{s: t, depth: 3, git: sc.git, digest: sc.digest, code: sc.code}
	sub.scan()
	back := func(p int, end bool) int { // position in t to position in s
		lo := 0
		for k := 0; k < len(pos); k += 2 {
			if pos[k] < p || pos[k] == p && !end {
				lo = k
			}
		}
		return pos[lo+1] + p - pos[lo]
	}
	for _, x := range sub.spans {
		p, q := back(x.s, false), back(x.e, true)
		if q-p == x.e-x.s || q <= p || strings.Contains(x.value(t), phOpen) {
			continue // no join inside: the normal pass has seen it
		}
		x.val = x.value(t)
		x.s, x.e = p, q
		if q < len(s) && p > 0 && isQuote(s[p-1]) && isQuote(s[q]) && s[p-1] != s[q] {
			x.s, x.e = p-1, q+1
		}
		sc.spans = append(sc.spans, x)
	}
}

func isQuote(c byte) bool { return c == '"' || c == '\'' || c == '`' }

// phrases finds seed phrases: twelve or more BIP39 words in a row.
func (sc *scanner) phrases() {
	s := sc.s
	n := len(s)
	count, first, last := 0, 0, 0
	var words [12][2]int
	end := func() {
		if count >= 12 && varied(s[first:last]) {
			sc.add(first, last, "seed-phrase", true)
		}
		count = 0
	}
	for i := 0; i < n; {
		// Every candidate word is 3 to 8 lower-case letters: skip others quickly.
		if class[s[i]]&cLower == 0 {
			i++
			continue
		}
		j := i + 1
		for j < n && class[s[j]]&cLower != 0 {
			j++
		}
		ok := j-i >= 3 && j-i <= 8 && (i == 0 || class[s[i-1]]&(cTok|cStop) == 0 || i > 1 && s[i-1] == 'n' && s[i-2] == '\\') && (j == n || class[s[j]]&cTok == 0)
		if ok && count > 0 {
			gap := s[last:i]
			ok = len(gap) <= 6 && strings.Trim(gap, " ,\"'\n\r\t.0123456789") == ""
			if !ok {
				end()
				ok = true
			}
		}
		if !ok {
			end()
			i = j
			continue
		}
		if count < 12 {
			words[count] = [2]int{i, j}
		}
		if count == 0 {
			first = i
		}
		count++
		if count == 12 { // only now pay for the lookups
			bad := -1
			for k := 11; k >= 0; k-- {
				if !bipWord(s[words[k][0]:words[k][1]]) {
					bad = k
					break
				}
			}
			if bad >= 0 {
				copy(words[:], words[bad+1:])
				count = 11 - bad
				first = words[0][0]
			}
		} else if count > 12 && !bipWord(s[i:j]) {
			count--
			end()
			i = j
			continue
		}
		last = j
		i = j
	}
	end()
}

// varied tells a seed phrase from a few words repeated.
func varied(s string) bool {
	seen := map[string]bool{}
	for p, n := 0, 0; p < len(s) && n < 24; {
		for p < len(s) && class[s[p]]&cLower == 0 {
			p++
		}
		q := p
		for q < len(s) && class[s[q]]&cLower != 0 {
			q++
		}
		if q > p {
			seen[s[p:q]] = true
			n++
		}
		p = q
	}
	return len(seen) >= 9
}

func bipWord(w string) bool {
	k := w
	if len(w) == 3 {
		k = w + "_"
	}
	k = k[:4]
	lo, hi := 0, len(bip39)/4
	for lo < hi {
		m := (lo + hi) / 2
		if bip39[m*4:m*4+4] < k {
			lo = m + 1
		} else {
			hi = m
		}
	}
	return lo*4 < len(bip39) && bip39[lo*4:lo*4+4] == k
}

// pgpass handles host:port:database:user:password lines.
func (sc *scanner) pgpass() {
	s := sc.s
	if !strings.Contains(s, ":5432:") && !strings.Contains(s, ":*:") && !strings.Contains(s, "pgpass") {
		return
	}
	for p := 0; p < len(s); {
		q := p + strings.IndexByte(s[p:]+"\n", '\n')
		l := s[p:q]
		if len(l) > 1024 {
			l = l[:1024]
		}
		at := p
		p = q + 1
		// The line may be inside quotes: echo 'h:5432:d:u:pw' > ~/.pgpass
		b := len(l)
		if k := strings.IndexAny(l, "\"'"); k >= 0 {
			at, l = at+k+1, l[k+1:]
			b = strings.IndexAny(l, "\"'")
			if b < 0 {
				b = len(l)
			}
		} else if k := strings.LastIndexByte(l, ' '); k >= 0 && !strings.Contains(l, " > ") && !strings.Contains(l, " >> ") {
			at, l = at+k+1, l[k+1:]
			b = len(l)
		} else if k >= 0 {
			if k = strings.Index(l, " >"); k > 0 {
				l = l[:k]
				k = strings.LastIndexByte(l, ' ')
				at, l = at+k+1, l[k+1:]
				b = len(l)
			}
		}
		l = strings.TrimRight(l[:b], "\r")
		f := strings.SplitN(l, ":", 5)
		if len(f) != 5 || f[4] == "" || f[1] == "" || f[0] == "" || f[2] == "" || f[3] == "" || isRef(f[4], 0) || strings.Contains(f[4], phOpen) {
			continue
		}
		if f[1] != "*" && (classesIn(f[1])&(cUpper|cLower) != 0 || len(f[1]) > 5) {
			continue
		}
		sc.add(at+len(l)-len(f[4]), at+len(l), "password", true)
	}
}

// kubeSecrets redacts every value under data: and stringData: of a Kubernetes Secret,
// whatever its key is called.
func (sc *scanner) kubeSecrets() {
	s := sc.s
	for at := 0; ; {
		k := strings.Index(s[at:], "kind: Secret")
		if k < 0 {
			return
		}
		k += at
		at = k + len("kind: Secret")
		if at < len(s) && s[at] > ' ' {
			continue
		}
		a := strings.LastIndex(s[:k], "\n---") + 1
		if k-a > 1<<16 {
			a = k - 1<<16
		}
		z := strings.Index(s[k:], "\n---")
		if z < 0 {
			z = len(s)
		} else {
			z += k
		}
		in, indent := false, 0
		for p := a; p < z; {
			q := p + strings.IndexByte(s[p:z]+"\n", '\n')
			l := strings.TrimRight(s[p:q], "\r ")
			t := strings.TrimLeft(l, " ")
			d := len(l) - len(t)
			switch {
			case t == "" || t[0] == '#':
			case in && d > indent:
				if c := strings.Index(t, ": "); c > 0 {
					v := strings.Trim(t[c+2:], `"' `)
					if len(v) >= 4 && v != "true" && v != "false" && !isRef(v, 0) && !strings.Contains(v, phOpen) {
						b := p + strings.LastIndex(l, v)
						sp := span{s: b, e: b + len(v), kind: "k8s-secret", global: !commonWord(v)}
						if x := decode64(v); printable(x) && len(x) >= 6 {
							sp.more = []string{strings.TrimSpace(string(x))}
						}
						sc.spans = append(sc.spans, sp)
					}
				} else if len(t) >= 8 && !strings.HasSuffix(t, ":") && !strings.Contains(t, phOpen) { // block scalar
					sc.add(p+d, p+len(l), "k8s-secret", true)
				}
			default:
				in = t == "data:" || t == "stringData:"
				indent = d
			}
			p = q + 1
		}
		at = max(at, z)
	}
}
