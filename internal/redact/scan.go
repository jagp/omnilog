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
	joins       [][2]int // quotes and signs between two pieces of what may be one token
	tableHead   int      // start of the last table heading, how often it was used, and
	tableCols   int      // where its rows end
	tableEnd    int
	safe        [][2]int // parts that are not secret, whatever they look like
	seedDone    int      // words before this were looked at for seed phrases
	passLines   bool     // may hold host:port:db:user:password lines
	kube        bool     // may hold a Kubernetes Secret
	field       int8     // what the text is, see fieldOf
	grams       *grams   // of a short text
	low         string   // a short text in lower case
	isHot       int8     // whether it speaks of secrets: 0 not yet known
	bin         bool     // the strings of a binary file: only what context marks
	refs        []string // expressions that stand where a secret should
}

func (sc *scanner) add(s, e int, kind string, global bool) {
	if e > s {
		sc.spans = append(sc.spans, span{s: s, e: e, kind: kind, global: global})
	}
}

// triggers are three letters from every word that can announce a secret or name a tool
// that takes one, chosen to be rare in other words. '-' and 'm' count as the same letter, '`' and space too.
const triggers = "pas pwd psw psk sec key tok aut cre coo ses sig pin otp pep cvv cvc jwt mfa bea asi mne cov " +
	"sen nnw ras two aro lav otd mdp mmu tif lic " + // senha kennwort contrasena wachtwoord parola clave motdepasse, community, identified, licence
	"cur gin rgo ctl sql iad smc ssh cke odm lda nss zip ngo smb tpa sud chp vau rad rmo abb wpa bcp ipm elm `az twi cra sko gct snm xh` ttp osq inf rar `7z "

// scan fills sc.spans, in one pass over the text and a few rare extra ones.
func (sc *scanner) scan() {
	initTables()
	s := sc.s
	n := len(s)
	if !sc.lite && !sc.bin && sc.depth == 0 && n <= 1<<14 {
		sc.grams = gramsOf(s)
	}
	var roll uint32
	words, wordEnd := 0, 0 // short lower-case words in a row, and where the last one ends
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
			all := cl
			for j < n {
				c := class[s[j]]
				if c&cTok == 0 {
					break
				}
				all |= c
				roll = roll<<5 | uint32(s[j]&31)
				if k := roll & 0x7fff; trigram[k>>6]&(1<<(k&63)) != 0 {
					sc.word(max(j-2, 0))
				}
				j++
			}
			if j < n && (s[j] == '=' || s[j] == ':' || s[j] == '[' || s[j] == ' ' || s[j] == '"' || s[j] == '\'') && j-i >= 2 && (s[j-1]|0x20 == 'w' && s[j-2]|0x20 == 'p' || s[j-1] == 'T' && s[j-2] == 'A' && j-i >= 3 && s[j-3] == 'P') {
				sc.word(j - 2)
			}
			if all&(cUpper|cDigit) == 0 && j-i >= 3 && j-i <= 8 && cl&cLower != 0 {
				if i-wordEnd > 6 {
					words = 0
				}
				wordEnd = j
				if words++; words >= 12 && j > sc.seedDone {
					sc.phrases(max(sc.seedDone, j-160), j)
				}
			} else if all&(cUpper|cLower) != 0 {
				words = 0
			}
		}
		if j-i == 4 && !sc.lite && j+1 < n && s[j] == ' ' && class[s[i]]&class[s[i+3]]&class[s[j+1]]&cDigit != 0 {
			sc.card(i, j)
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
		if len(s) <= 1<<14 && sc.depth == 0 && !sc.bin {
			sc.short()
		}
		if len(sc.refs) > 0 && len(s) <= 1<<16 {
			sc.trace()
		}
		if sc.passLines {
			sc.pgpass()
		}
		if sc.kube {
			sc.kubeSecrets()
			sc.kubeJSON()
		}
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
	for q := i; q > 1 && s[q-1] == '.' && i-q < 12; { // SG.xxx, dp.pt.xxx
		q--
		for q > 0 && class[s[q-1]]&cIdent != 0 && i-q < 12 {
			q--
		}
		if len(prefixAt[s[q]]) > 0 {
			if e := sc.format(q, j); e > 0 {
				return e
			}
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
	if !sc.lite && !sc.bin {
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
	case '(':
		if !sc.lite && i > 1 && i+1 < len(s) {
			if class[s[i-1]]&cIdent != 0 {
				sc.call(i)
			}
			if k := i - 1; s[k] == 'p' || s[k] == 'x' || s[k] == '@' {
				sc.dsn(i)
			}
		}
		return 0
	case '"', '\'', '\\':
		if !sc.lite && i > 0 && (class[s[i-1]]&cTok != 0 || s[i-1] == '=' || s[i-1] == '.') {
			if k := len(sc.joins); k > 0 && sc.joins[k-1][1] > i {
				return 0
			}
			if e := joinEnd(s, i, len(s) <= 1<<14); e > 0 && e < len(s) && (class[s[e]]&cTok != 0 || s[e] == '=' || s[e] == '.') {
				sc.joins = append(sc.joins, [2]int{i, e})
			}
		}
		return 0
	case ':':
		if k := i + 1; k < len(s) {
			switch s[k] {
			case '*', '5':
				sc.passLines = sc.passLines || after(s, k, "*:") || after(s, k, "5432:")
			case ' ', '"':
				if i >= 5 && (after(s, k, " Secret") && s[i-4:i] == "kind" || s[i-5:i] == `kind"` && (after(s, k, ` "Secret"`) || after(s, k, `"Secret"`))) {
					sc.kube = true
				}
			}
		}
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
	case 0xc5:
		if i >= 3 && s[i-3:i] == "has" && after(s, i, "ło") {
			sc.key(i-3, i+3, clsPassword, "password")
		}
		return 0
	case 0xe5, 0xe3, 0xd0:
		if !sc.lite {
			for _, w := range [...]string{"密码", "密碼", "口令", "密钥", "パスワード", "пароль", "Пароль"} {
				if strings.HasPrefix(s[i:], w) {
					b := i + len(w)
					for _, l := range [...]string{"：", "是", "为", "は"} {
						if after(s, b, l) {
							sc.value(b+len(l), clsPassword, "password", ctxLoose, "password")
						}
					}
					sc.key(i, b, clsPassword, "password")
					break
				}
			}
		}
		return 0
	}
	if !sc.lite && !sc.bin && i >= sc.symDone && (i > 0 && isAlnum(s[i-1]) || i+1 < len(s) && isAlnum(s[i+1])) {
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
	if h := s[a:min(len(s), a+60)]; !sc.lite && (strings.HasPrefix(h, "hooks.") || strings.Contains(h[:max(0, strings.IndexByte(h, '/'))], "webhook")) { // whoever has the address may post
		for p := a + max(0, strings.IndexByte(h, '/')); p < len(s) && p-a < 400; {
			q := p + 1
			for q < len(s) && (class[s[q]]&cIdent != 0) {
				q++
			}
			if w := s[min(p+1, len(s)):min(q, len(s))]; len(w) >= 5 && classesIn(w)&cDigit != 0 {
				sc.add(p+1, q, "url-credential", len(w) >= 12)
			}
			if q >= len(s) || s[q] != '/' {
				break
			}
			p = q
		}
	}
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
	if len(pw) < 2 || isRef(pw, 0) || name != "" && isRef(name, 0) && wordy(pw) {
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
	if left && right && s[a] != '-' && (strongPassword(s[a:b]) || len(s) <= 1<<14 && noDigits(s[a:b])) && (!sc.isCode() || inString(s, a)) {
		sc.add(a, b, "password", true)
	}
}

// noDigits recognises generated passwords that happen to have no digit: tTGa*EvVoiL%xL.
func noDigits(v string) bool {
	if len(v) < 12 || strings.Count(v, "%") > 2 || classesIn(v)&(cUpper|cLower|cDigit) != cUpper|cLower {
		return false
	}
	syms := 0
	var b [72]byte
	k := b[:0]
	for i := 0; i < len(v) && len(k) < len(b); i++ {
		if isAlnum(v[i]) {
			k = append(k, v[i])
		} else if class[v[i]]&cSym != 0 {
			syms++
		} else if v[i] == '.' || v[i] == '=' {
			return false
		}
	}
	return syms > 0 && score(string(k)) > 80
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
		if k := strings.LastIndexByte(v, '@'); kinds == 1 && syms == 1 && (strings.IndexByte(v[:k], '.') > 0 || strings.IndexByte(v[:k], '_') > 0) || kinds == 1 && strings.IndexByte(v[k:], '.') > 0 || syms == 1 && k > 0 && wordy(v[:k]) && wordy(v[k+1:]) && k < len(v)-4 {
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
	if turns*3 >= len(v) && len(v) >= 12 && strings.IndexByte(v, '=') < 0 {
		var b [72]byte
		k := b[:0]
		for i := 0; i < len(v) && len(k) < len(b); i++ {
			if isAlnum(v[i]) {
				k = append(k, v[i])
			}
		}
		if score(string(k)) > 72 {
			return true
		}
	}
	return syms <= 3 && turns*2 >= len(v) && strings.IndexAny(v, "=") < 0
}

// joined finds secrets that quoting or concatenation splits in two: "sk-""abc",
// 'sk-' + 'abc', s"k-"abc, a backslash at the end of a line.
func (sc *scanner) joined() {
	for from, k := 0, 1; k <= len(sc.joins); k++ {
		if k == len(sc.joins) || sc.joins[k][0]-sc.joins[k-1][1] > 160 || k-from > 400 {
			sc.window(sc.joins[from:k])
			from = k
		}
	}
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
	for k < len(s) && k-j < 40 && (s[k] <= ' ' || s[k] == '\\' && k+1 < len(s) && s[k+1] <= ' ') {
		k++
	}
	if k < len(s) && (s[k] == '+' || s[k] == '.' || s[k] == '&' || s[k] == '~') || k > j && k < len(s) && (s[k] == '"' || s[k] == '\'') && strings.IndexByte(s[j:k], '\n') >= 0 {
		if s[k] != '"' && s[k] != '\'' {
			k++
			for k < len(s) && k-j < 80 && (s[k] <= ' ' || s[k] == '\\' && k+1 < len(s) && s[k+1] <= ' ') {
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
func (sc *scanner) window(joins [][2]int) {
	s := sc.s
	a := max(0, joins[0][0]-100)
	for x := joins[0][0] - 1; x > a; x-- {
		if s[x] == '\n' {
			a = x + 1
		}
	}
	z := min(len(s), joins[len(joins)-1][1]+120)
	var b strings.Builder
	var pos []int // pos[k]: where the k-th kept piece starts in the text and in b
	at := a
	for _, j := range joins {
		if j[0] > at {
			pos = append(pos, b.Len(), at)
			b.WriteString(s[at:j[0]])
		}
		at = j[1]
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

// phrases finds seed phrases, twelve or more BIP39 words in a row, in the row of short
// words that begins after from and goes on past upto.
func (sc *scanner) phrases(from, upto int) {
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
	i := from
	defer func() { sc.seedDone = i }()
	for i < n && (count > 0 || i < upto) {
		// Every candidate word is 3 to 8 lower-case letters: skip others quickly.
		if class[s[i]]&cLower == 0 {
			i++
			continue
		}
		j := i + 1
		for j < n && class[s[j]]&cLower != 0 {
			j++
		}
		ok := j-i >= 3 && j-i <= 8 && (i == 0 || class[s[i-1]]&cTok == 0 && (class[s[i-1]]&cStop == 0 || isQuote(s[i-1])) || i > 1 && s[i-1] == 'n' && s[i-2] == '\\') && (j == n || class[s[j]]&cTok == 0)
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
	return len(seen) >= 7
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

// lineBreak returns where the line that holds p ends.
func lineBreak(s string, p int) int {
	if k := strings.IndexByte(s[p:], '\n'); k >= 0 {
		return p + k
	}
	return len(s)
}

// lineNear is lineBreak for one look among many: it goes no further than 1 KB.
func lineNear(s string, p int) int {
	p = min(p, len(s))
	return lineBreak(s[:min(len(s), p+1024)], p)
}

// pgpass handles host:port:database:user:password lines.
func (sc *scanner) pgpass() {
	s := sc.s
	for p := 0; p < len(s); {
		q := lineBreak(s, p)
		l := s[p:q]
		if strings.Count(l[:min(len(l), 200)], ":") < 4 {
			p = q + 1
			continue
		}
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
		if classesIn(f[3])&(cUpper|cLower) == 0 && strings.IndexByte(f[4], '/') >= 0 { // /etc/passwd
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
			q := min(z, lineBreak(s, p))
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

// kubeJSON does the same for a Secret written as JSON.
func (sc *scanner) kubeJSON() {
	s := sc.s
	for _, name := range [...]string{`"data"`, `"stringData"`} {
		for at := 0; ; {
			k := strings.Index(s[at:], name)
			if k < 0 {
				break
			}
			at += k + len(name)
			p := at
			for p < len(s) && p-at < 20 && (s[p] <= ' ' || s[p] == ':') {
				p++
			}
			if p >= len(s) || s[p] != '{' {
				continue
			}
			for p++; p < len(s); { // "name": "value",
				var v found
				for k := 0; k < 2; k++ {
					for p < len(s) && (s[p] <= ' ' || s[p] == ',' || s[p] == ':') {
						p++
					}
					if p >= len(s) || s[p] != '"' {
						v.ok = false
						break
					}
					e := closeQuote(s, p+1, '"', 0)
					if e < 0 {
						v.ok = false
						break
					}
					v = found{s: p + 1, e: e, val: s[p+1 : e], q: '"', ok: true}
					p = e + 1
				}
				if !v.ok {
					break
				}
				if len(v.val) >= 4 && !isRef(v.val, '"') && !strings.Contains(v.val, phOpen) {
					sp := span{s: v.s, e: v.e, kind: "k8s-secret", global: !commonWord(v.val)}
					if x := decode64(v.val); printable(x) && len(x) >= 6 {
						sp.more = []string{strings.TrimSpace(string(x))}
					}
					sc.spans = append(sc.spans, sp)
				}
			}
			at = min(max(at, p), len(s))
		}
	}
}
