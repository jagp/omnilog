package redact

import "strings"

// Rules for short texts only: commands, descriptions, search patterns. They look at the
// text as a whole, which would be too slow and too eager for files.

// hotWords announce that a text deals with a secret.
var hotWords = [...]string{"pass", "secret", "token", "credential", "login", "log in", "api key", "apikey", "auth", "crypt", "vault", "kinit", "-key", "env add", "wifi", "wi-fi", "unseal"}

func hot(s string) bool {
	var buf [512]byte
	l := string(lowerInto(buf[:0], s))
	for _, w := range hotWords {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}

// grams is the set of the three-letter pieces of a text, which tells fast what words it
// cannot hold.
type grams [512]uint64

func gramsOf(s string) *grams {
	g := new(grams)
	r := uint32(0)
	for i := 0; i < len(s); i++ {
		r = r<<5 | uint32(s[i]&31)
		k := r & 0x7fff
		g[k>>6] |= 1 << (k & 63)
	}
	return g
}

// has reports whether w, or w in another case, may be in the text.
func (g *grams) has(w string) bool {
	for i := 0; i+3 <= len(w); i++ {
		if k := tri(w[i], w[i+1], w[i+2]); g[k>>6]&(1<<(k&63)) == 0 {
			return false
		}
	}
	return true
}

// hot is hot for the whole short text.
func (sc *scanner) hot() bool {
	if sc.isHot == 0 {
		sc.isHot = -1
		for _, w := range hotWords {
			if sc.grams.has(w) && strings.Contains(sc.low, w) {
				sc.isHot = 1
				break
			}
		}
	}
	return sc.isHot > 0
}

func (sc *scanner) short() {
	s := sc.s
	sc.low = lowerOf(s)
	switch sc.field {
	case fieldReveal:
		sc.revealed()
	case fieldSecrets:
		sc.listed()
	case fieldEnv:
		sc.settings()
	case fieldCommand, fieldProse:
		sc.quoted()
	case fieldPattern:
		sc.pattern(0, len(s))
	}
	sc.meaning()
	sc.commands()
	sc.feeding()
	sc.stored()
	sc.lines()
	sc.leet()
	sc.numbered(sc.field != fieldPattern && len(s) <= 1<<12 && sc.hot() && (sc.field == fieldCommand || !sc.isCode()))
	sc.typed()
	if !sc.isCode() {
		sc.signed()
		low := sc.low
		sc.speech(low)
		sc.numbers(low)
		sc.invented()
		sc.pairs(low)
		sc.opened(low)
		sc.diceware(low)
	}
	if k := strings.Index(s, "net use"); k >= 0 {
		sc.command(k, k+3)
	}
	for _, w := range [...]string{"lftp ", "ncftpput ", "ncftpget ", "psexec ", "caddy ", "ab ", "steghide ", "ccrypt ", "mc ", "composer "} {
		if !sc.grams.has(w) {
			continue
		}
		if k := strings.Index(s, w); k >= 0 {
			sc.command(k, k+len(w)-1)
		}
	}
	if k := strings.Index(s, "oracle:thin:"); k >= 0 { // jdbc:oracle:thin:user/password@host
		a, b := strings.IndexByte(s[k:], '/'), strings.IndexByte(s[k:], '@')
		if a > 0 && b > a+1 && b < 200 && !isRef(s[k+a+1:k+b], 0) {
			sc.add(k+a+1, k+b, "url-password", b-a > 6)
		}
	}
	for _, w := range [...]string{" /p:", " /rp ", " /d "} { // as Windows tools write it
		k := strings.Index(s, w)
		if k < 0 || w == " /d " && !(strings.Contains(s, "reg add") && strings.Contains(s, "assword")) {
			continue
		}
		at := k + len(w)
		if w, _ := shellWords(s, at, nil); len(w) > 0 {
			sc.addArg(w[0], 0, clsPassword, "password")
		}
	}
	if len(s) <= 1<<12 && (sc.hot() || strings.Contains(sc.low, "unlock") || strings.Contains(sc.low, "| base64")) {
		sc.fed()
	}
	if len(s) > 1<<12 || !sc.hot() {
		return
	}
	if sc.isCode() {
		return
	}
	sc.odd()
	if sc.field != fieldAny || len(s) <= 1<<10 {
		sc.joinedWords()
	}
	sc.loginPair()
	sc.replaced()
	sc.mixed()
}

// fed takes X from `<<< X`, `<(echo X)` and `echo X | cmd` when the command line speaks
// of secrets.
func (sc *scanner) fed() {
	s := sc.s
	for n, at := 0, 0; n < 40 && at < len(s); n++ {
		k := strings.Index(s[at:], "<<<")
		if k < 0 {
			break
		}
		k += at
		at = k + 3
		if w, _ := shellWords(s, at, nil); len(w) > 0 && hot(commandLine(s, k)) {
			sc.pipedValue(w[0])
		}
	}
	for _, name := range [...]string{"echo ", "printf "} {
		for n, at := 0, 0; n < 40 && at < len(s); n++ {
			k := strings.Index(s[at:], name)
			if k < 0 {
				break
			}
			k += at
			at = k + len(name)
			if k > 0 && isAlnum(s[k-1]) {
				continue
			}
			w, end := shellWords(s, at, nil)
			for end < len(s) && (s[end] == ' ' || isQuote(s[end])) {
				end++
			}
			sub := k > 1 && s[k-1] == '(' && s[k-2] == '<'
			if end >= len(s) || !(s[end] == '|' && (strings.HasPrefix(strings.TrimLeft(s[end:], "| "), "base64") && strings.IndexByte(s[at:end], ':') > 0 || hot(s[end:min(lineBreak(s, end), end+200)]) || unlocks(s[end:min(lineBreak(s, end), end+60)])) || sub) {
				continue
			}
			for _, x := range w {
				if c := strings.IndexByte(x.val, ':'); c > 1 && strings.Count(x.val, ":") == 1 && len(x.val)-c > 5 && strings.IndexAny(x.val, " /$%{") < 0 && strings.HasPrefix(strings.TrimLeft(s[end:], "| "), "base64") {
					sc.addArg(x, c+1, clsPassword, "password") // echo bob:x | base64
				}
				if n := strings.Count(x.val, " "); n > 0 && n < 8 && s[end] == '|' && unlocks(s[end:min(lineBreak(s, end), end+60)]) && lettersOnly(strings.ReplaceAll(x.val, " ", "")) && !trouble(x.val) {
					sc.pipedValue(x) // echo "a few words" | box unseal
				}
				if len(x.val) >= 6 && x.val[0] != '-' && strings.IndexAny(x.val, " %") < 0 && classesIn(x.val)&cDigit != 0 {
					sc.pipedValue(x)
				}
			}
		}
	}
}

// unlocks reports whether a command opens something.
func unlocks(c string) bool {
	for _, w := range [...]string{"unlock", "unseal", "decrypt", "login", "luksOpen", "auth"} {
		if strings.Contains(c, w) {
			return true
		}
	}
	return false
}

// commandLine returns the text before k on its line.
func commandLine(s string, k int) string {
	a := k
	for a > 0 && s[a-1] != '\n' && k-a < 300 {
		a--
	}
	return s[a:k]
}

// loginPair takes the password from "login bob / x", "log in as admin with x".
func (sc *scanner) loginPair() {
	s := sc.s
	for _, w := range [...]string{"ogin ", "og in ", "ogged in ", "redentials ", "reds ", "uthenticate as ", "ifi", "SSID", "ccount ", "reds: ", "redentials: ", "ogin: "} {
		for n, at := 0, 0; n < 10; n++ {
			k := strings.Index(s[at:], w)
			if k < 0 {
				break
			}
			at += k + len(w)
			line := s[at:min(len(s), at+80, lineBreak(s, at))]
			for _, sep := range [...]string{" / ", " with ", "/", ":"} {
				if k := strings.Index(line, sep); k >= 0 {
					p := at + k + len(sep)
					sc.loose(p, clsPassword, "password")
					for p < len(s) && (isQuote(s[p]) || s[p] == ' ') {
						p++
					}
					if e := sc.saying(p); e > 0 && sep == " / " {
						sc.add(p, e, "password", true)
						break
					}
					e := p
					for e < len(s) && class[s[e]]&cBreak == 0 {
						e++
					}
					v := strings.TrimRight(s[p:e], ".,;)")
					if n := strings.Trim(line[:k], " `'\"("); n != "" && len(n) < 40 && (strings.Count(n, " ") < 2 || strings.Count(n, " ") < 5 && !letters(v)) && sc.spoken(v, false, true, false) && !(sep == "/" && strings.IndexByte(v, '-') < 0 && classesIn(v)&cDigit == 0) {
						sc.add(p, p+len(v), "password", len(v) >= 6)
					}
					break
				}
			}
		}
	}
}

// mixed takes words that mix letters and digits as no name does, in a text that speaks
// of secrets.
func (sc *scanner) mixed() {
	s := sc.s
	for i := 0; i < len(s); {
		if class[s[i]]&cIdent == 0 {
			i++
			continue
		}
		j := i
		for j < len(s) && class[s[j]]&cIdent != 0 {
			j++
		}
		w := s[i:j]
		a := i
		i = j
		c := classesIn(w)
		if len(w) < 8 || len(w) > 24 || c&cDigit == 0 || c&(cUpper|cLower) == 0 || hexOnly(w) || s[max(0, a-1)] == '.' || j < len(s) && (s[j] == '.' && j+1 < len(s) && isAlnum(s[j+1]) || s[j] == '/' || s[j] == '(' || s[j] == '=' || s[j] == ':') || isUUID(w) || digestName(w) > 0 {
			continue
		}
		part := false
		for _, x := range strings.FieldsFunc(w, func(r rune) bool { return r == '-' || r == '_' }) {
			part = part || len(x) >= 8 && classesIn(x)&cDigit != 0 && !hexOnly(x) && score(x) > 50
		}
		if part && !sc.exempt(a, j) && sc.tempPath(a, j) == 0 && !strings.HasPrefix(w, "--") {
			sc.add(a, j, "password", true)
		}
	}
}

// credentialCall takes the last string of login("bob", "x"), BasicAuth("bob", "x") and
// auth=("bob", "x"). b is the end of the name.
func (sc *scanner) credentialCall(name string, b int) {
	var buf [40]byte
	if len(name) > len(buf) {
		return
	}
	l := string(lowerInto(buf[:0], name))
	if !strings.Contains(l, "auth") && !strings.Contains(l, "login") && !strings.Contains(l, "credential") && !strings.Contains(l, "signin") && l != "begin" {
		return
	}
	s := sc.s
	p := b + 1
	if s[b] == '=' {
		p++
	}
	var v found
	for n := 0; n < 5 && p < len(s); n++ {
		for p < len(s) && (s[p] <= ' ' || s[p] == ',') {
			p++
		}
		if p >= len(s) || !isQuote(s[p]) {
			break
		}
		x := sc.extract(p, ctxCode)
		if !x.ok {
			break
		}
		v = x
		p = x.e + 1
	}
	if v.ok && strings.IndexAny(v.val, " /:%") < 0 {
		if passwordLike(v.val) && classesIn(v.val)&cDigit != 0 {
			sc.accept(v, clsPassword, ctxCode, "password")
		} else if s[b] == '=' {
			sc.literal(v, false)
		}
	}
}

// sqlValues takes x from (name, password) VALUES ('bob', 'x'). s[a:b] is the column.
func (sc *scanner) sqlValues(a, b, cls int) {
	s := sc.s
	if cls < clsToken {
		return
	}
	win := s[b:min(len(s), b+300)]
	k := strings.Index(win, "VALUES")
	if k < 0 {
		k = strings.Index(win, "values")
	}
	if k < 0 || strings.IndexByte(win[:k], ';') >= 0 {
		return
	}
	col, o := 0, a
	for ; o > 0 && a-o < 400 && s[o-1] != '('; o-- {
		if s[o-1] == ',' {
			col++
		}
	}
	for p := b + k + 6; p < len(s); { // each row
		for p < len(s) && (s[p] <= ' ' || s[p] == ',') {
			p++
		}
		if p >= len(s) || s[p] != '(' {
			return
		}
		p++
		for c := 0; ; c++ {
			for p < len(s) && s[p] <= ' ' {
				p++
			}
			if p < len(s) && isQuote(s[p]) {
				e := closeQuote(s, p+1, s[p], 0)
				if e < 0 {
					return
				}
				if c == col {
					sc.accept(found{s: p + 1, e: e, val: s[p+1 : e], q: s[p], ok: true}, cls, ctxData, "password")
				}
				p = e + 1
			}
			for p < len(s) && s[p] != ',' && s[p] != ')' {
				p++
			}
			if p >= len(s) {
				return
			}
			p++
			if s[p-1] == ')' {
				break
			}
		}
	}
}

// replaced takes the new text of s/password/x/ in a sed or perl command.
func (sc *scanner) replaced() {
	s := sc.s
	for n, at := 0, 0; n < 20; n++ {
		k := strings.Index(s[at:], "s/")
		if k < 0 {
			return
		}
		at += k + 2
		if at > 2 && isAlnum(s[at-3]) {
			continue
		}
		f := strings.SplitN(s[at:min(len(s), at+400, lineBreak(s, at))], "/", 3)
		if len(f) < 3 || !hot(f[0]) && classesIn(f[0])&cAlnum == 0 {
			continue
		}
		if k := strings.LastIndexAny(f[1], "=: "); (k > 0 && classify(strings.Trim(f[1][:k], `"' :=`)) >= clsToken || k < 0 && (hot(f[2]) || hot(f[0]) || strings.Contains(f[0], "changeme") || strings.Contains(f[0], "CHANGEME"))) && acceptLiteral(f[1][k+1:], false) && strings.IndexAny(f[1][k+1:], "\\()&$/.") < 0 {
			p := at + len(f[0]) + 1 + k + 1
			sc.add(p, p+len(f[1])-k-1, "password", true)
			continue
		}
		v := f[1][strings.LastIndexAny(f[1], "=: ")+1:]
		v = strings.Trim(v, `"'\`)
		if len(v) >= 6 && passwordLike(v) && classesIn(v)&cDigit != 0 && (!hot(v) || score(v) > 60) && !isRef(v, 0) && strings.IndexAny(v, `\()[]*&`) < 0 && !strings.Contains(v, phOpen) {
			p := at + len(f[0]) + 1 + strings.LastIndex(f[1], v)
			sc.add(p, p+len(v), "password", true)
		}
	}
}

// pattern looks at each alternative of a search pattern: whoever searches for hunter2x or
// velvet-otter-91 searches for a password.
func (sc *scanner) pattern(from, to int) {
	s := sc.s[:to]
	for i := from; i < len(s) && len(s) < 1000; {
		if class[s[i]]&cAlnum == 0 || i > 0 && s[i-1] == '\\' {
			i++
			continue
		}
		j := i
		for j < len(s) && (class[s[j]]&cIdent != 0 || strings.IndexByte("!@#*&%", s[j]) >= 0 && j > i && isAlnum(s[j-1]) && !(s[j] == '*' && j+1 < len(s) && !isAlnum(s[j+1]))) {
			j++
		}
		w := s[i:j]
		if loaded(strings.NewReplacer("_", "", "-", "").Replace(w)) && classesIn(w[len(w)-2:])&(cUpper|cLower) == 0 && classesIn(w[len(w)-2:])&cDigit != 0 {
			sc.add(i, j, "password", true)
		}
		if k := strings.IndexAny(w, "-_"); k >= 4 && letters(w) && len(w)-k > 4 && !ordinaryPart(w[:k]) {
			strange := true
			for _, p := range strings.FieldsFunc(w[k:], func(r rune) bool { return r == '-' || r == '_' }) {
				strange = strange && len(p) >= 4 && !ordinaryPart(p)
			}
			if strange {
				sc.add(i, j, "password", true) // velvet-otter
			}
		}
		if i > 2 && s[i-1] == ':' && class[s[i-2]]&cLower != 0 && len(w) >= 7 && !ordinary(w) && classesIn(w)&cUpper != 0 && classesIn(w)&cLower != 0 && (j == len(s) || s[j] == '"') { // bob:QuietPond
			sc.add(i, j, "password", true)
		}
		if strangeWords(w) {
			sc.add(i, j, "password", true)
		}
		if c := classesIn(w); len(w) >= 7 && c&cDigit != 0 && c&(cUpper|cLower) != 0 && !ordinary(w) && !hashAlgo(w) && !hexOnly(w) && !isUUID(w) && !ticket(w) && w[len(w)-1] != '_' && (j == len(s) || strings.IndexByte(").|\"' ", s[j]) >= 0) {
			sc.add(i, j, "password", true)
		}
		i = j
	}
}

// ticket recognises PROJ-1234 at the start of a branch or commit name.
func ticket(w string) bool {
	k := 0
	for k < len(w) && class[w[k]]&cUpper != 0 {
		k++
	}
	return k >= 2 && k+1 < len(w) && w[k] == '-' && class[w[k+1]]&cDigit != 0
}

// odd takes words with letters, digits and a sign inside, router!9, from texts that speak
// of secrets and are no commands.
func (sc *scanner) odd() {
	if sc.field == fieldCommand || sc.field == fieldPattern {
		return
	}
	s := sc.s
	for i := 0; i < len(s); i++ {
		if class[s[i]]&cSym == 0 || s[i] == '@' || s[i] == '^' || s[i] == '?' || i == 0 || !isAlnum(s[i-1]) {
			continue
		}
		a, b := i, i
		for a > 0 && i-a < 24 && class[s[a-1]]&(cAlnum|cSym) != 0 {
			a--
		}
		for b < len(s) && b-i < 24 && class[s[b]]&(cAlnum|cSym) != 0 {
			b++
		}
		w := s[a:b]
		i = b
		if c := classesIn(w); len(w) >= 6 && len(w) <= 24 && c&cDigit != 0 && c&(cUpper|cLower) != 0 && (a == 0 || class[s[a-1]]&cBreak != 0 || strings.IndexByte("(:=,", s[a-1]) >= 0) && (b == len(s) || class[s[b]]&cBreak != 0 || strings.IndexByte(".,;)", s[b]) >= 0) &&
			isAlnum(s[a]) && strings.IndexByte(w, '%') < 0 && !strings.Contains(w, "&&") && strings.IndexByte(w, '?') < 0 && !(strings.IndexByte(w, '#') > 0 && classesIn(w[strings.IndexByte(w, '#')+1:])&(cUpper|cLower) == 0 && ordinary(w[:strings.IndexByte(w, '#')])) {
			sc.add(a, b, "password", true)
		}
	}
}

// leet takes words with digits for letters, s3cret and Pa55w0rd: nobody names things so.
func (sc *scanner) leet() {
	s := sc.s
	for i := 1; i+2 < len(s); i++ {
		if class[s[i]]&cDigit == 0 && s[i] != '@' && s[i] != '$' || class[s[i-1]]&(cUpper|cLower) == 0 || class[s[i+1]]&(cUpper|cLower) == 0 && class[s[i+2]]&(cUpper|cLower) == 0 {
			continue
		}
		a, b := i, i
		ok := func(c byte) bool { return class[c]&(cAlnum|cSym) != 0 }
		for a > 0 && i-a < 24 && ok(s[a-1]) {
			a--
		}
		for b < len(s) && b-i < 24 && ok(s[b]) {
			b++
		}
		w := s[a:b]
		if len(w) >= 6 && len(w) <= 24 && (b == len(s) || strings.IndexByte("/=(_-:", s[b]) < 0) && (a == 0 || strings.IndexByte("/_-.", s[a-1]) < 0 || a > 1 && s[a-2] == ' ') && !hexOnly(w) && !hashAlgo(w) && unleet(w) {
			sc.add(a, b, "password", true)
		}
		i = b
	}
}

// unleet reports whether w becomes a word once its digits are letters again.
func unleet(w string) bool {
	var buf [24]byte
	for _, one := range [...]byte{'i', 'l'} {
		n, inner := 0, 0
		for i := 0; i < len(w); i++ {
			c := w[i]
			r := byte(0)
			switch c {
			case '0':
				r = 'o'
			case '1', '!':
				r = one
			case '3':
				r = 'e'
			case '4', '@':
				r = 'a'
			case '5', '$':
				r = 's'
			case '7':
				r = 't'
			default:
				if class[c]&(cUpper|cLower) == 0 {
					continue
				}
				r = c | 0x20
			}
			if r != c|0x20 {
				rest := false
				for k := i + 1; k < len(w); k++ {
					rest = rest || class[w[k]]&(cUpper|cLower) != 0
				}
				if !rest || n == 0 { // digits at the end are a number
					continue
				}
				inner++
			}
			buf[n] = r
			n++
		}
		if inner > 0 && n >= 5 && (inVocabulary(buf[:n]) || inList(" password passwd secret admin administrator letmein welcome qwerty dragon monkey master sunshine princess football shadow superman batman trustno iloveyou hacker friday monday summer winter spring autumn ", string(buf[:n]))) {
			return true
		}
	}
	return false
}

// typed takes the last literal of a line that fills in a password field, as browser tests do.
func (sc *scanner) typed() {
	s := sc.s
	for _, w := range [...]string{"send_keys(", "sendKeys(", ".type(", ".fill(", "fill_in ", "typewrite(", ".write(", "setValue(", "enterText(", "typeText(", "keyboard.type", "set_value(", ".clear().type", "replaceText(", "input_text(", "keystroke ", " stuff ", "send-keys ", ").value = "} {
		if !sc.grams.has(w) {
			continue
		}
		for at, n := 0, 0; n < 40; n++ {
			k := strings.Index(s[at:], w)
			if k < 0 {
				break
			}
			at += k + len(w)
			a, b := lineBefore(s, at), lineBreak(s, at)
			l := lowerOf(s[a:b])
			if b-a > 500 || !strings.Contains(l, "pass") && !strings.Contains(l, "pwd") && !strings.Contains(l, "secret") && !strings.Contains(l, "otp") {
				continue
			}
			var v found
			for p := at; p < b; p++ {
				if isQuote(s[p]) {
					x := sc.extract(p, ctxCode)
					if !x.ok {
						break
					}
					v, p = x, x.e
				}
			}
			if v.ok && v.e <= b && (!(letters(v.val) && ordinary(v.val)) || strings.HasSuffix(v.val, "pw") || strings.HasSuffix(v.val, "pass") || strings.HasSuffix(v.val, "secret")) {
				sc.literal(v, true)
			}
		}
	}
}

// lineBefore returns where the line that holds p starts.
func lineBefore(s string, p int) int {
	a := max(0, p-4096)
	return a + strings.LastIndexByte(s[a:p], '\n') + 1
}

// numbered takes words with a number behind, Marlin77 and browntrout2!, from texts that
// speak of secrets, and from any short text when a sign joins them: Barracuda!4.
func (sc *scanner) numbered(hot bool) {
	s := sc.s
	for i := 4; i < len(s); i++ {
		sign := strings.IndexByte("!@#$%&*", s[i]) >= 0 && i+1 < len(s) && class[s[i+1]]&cDigit != 0
		if !sign && class[s[i]]&cDigit == 0 || class[s[i-1]]&(cUpper|cLower) == 0 {
			continue
		}
		a, b := i, i+1
		for a > 0 && i-a < 24 && class[s[a-1]]&(cUpper|cLower) != 0 {
			a--
		}
		for b < len(s) && b-i < 6 && class[s[b]]&cDigit != 0 {
			b++
		}
		w := s[a:i]
		end := b
		if b < len(s) && strings.IndexByte("!#$*", s[b]) >= 0 && (b+1 == len(s) || class[s[b+1]]&cBreak != 0) {
			end++
		}
		at := i
		i = b
		named := a > 1 && (s[a-1] == '-' || s[a-1] == '_') // pw-marlin77
		if named {
			p := a - 1
			for p > 0 && class[s[p-1]]&(cUpper|cLower) != 0 {
				p--
			}
			named = classify(s[p:a-1]) >= clsSecret
		}
		if !hot && !sign && !named || end < len(s) && s[end] == '/' && !named {
			continue
		}
		if at-a < 5 || b-at > 5 || ordinary(w) || commonWord(w) || capitals(w) > 3 && !sign || end < len(s) && s[end] != '/' && (class[s[end]]&(cTok|cSym) != 0 || strings.IndexByte("(:=~\\", s[end]) >= 0 || s[end] == '.' && end+1 < len(s) && isAlnum(s[end+1])) || hashAlgo(s[a:b]) || camel(w) {
			continue
		}
		if a > 0 && class[s[a-1]]&cBreak == 0 && strings.IndexByte("(,:;[{=", s[a-1]) < 0 {
			if !named {
				continue
			}
		}
		if sign && !hot && (s[at] == '@' || class[s[a]]&cUpper == 0) {
			continue
		}
		sc.add(a, end, "password", true)
	}
}

// joinedWords takes two or more words that nothing technical joins, Sandhill-Crane or
// VelourMongoose9, from texts that speak of secrets.
func (sc *scanner) joinedWords() {
	s := sc.s
	for a := 0; a < len(s); {
		if class[s[a]]&(cUpper|cLower) == 0 || a > 0 && (class[s[a-1]]&cBreak == 0 && strings.IndexByte("(=[{,:/", s[a-1]) < 0) {
			a++
			continue
		}
		b := a + 1
		for b < len(s) && (class[s[b]]&(cAlnum|cSym) != 0 || strings.IndexByte("-_+", s[b]) >= 0) {
			b++
		}
		x := b
		for x > a && !isAlnum(s[x-1]) && (s[x-1] == '?' || s[x-1] == '-' || s[x-1] == '_') {
			x--
		}
		if w := s[a:x]; (b == len(s) || class[s[b]]&cBreak != 0 || strings.IndexByte(").,;]}", s[b]) >= 0) && !(b+1 < len(s) && s[b] == '.' && isAlnum(s[b+1])) && strangeWords(w) &&
			!(a > 0 && s[a-1] == '/' && (a < 2 || !isAlnum(s[a-2]) || strings.IndexByte(s[lineBefore(s, a):a-1], '/') >= 0)) {
			sc.add(a, x, "password", true)
		}
		a = b + 1
	}
}

// signed takes two words with a sign between and a number, Quiet!Pond3.
func (sc *scanner) signed() {
	s := sc.s
	for i := 4; i+4 < len(s); i++ {
		if class[s[i]]&cSym == 0 || s[i] == '@' || s[i] == '^' || s[i] == '?' || class[s[i-1]]&(cUpper|cLower) == 0 || class[s[i+1]]&cUpper == 0 {
			continue
		}
		a, b := i, i+1
		for a > 0 && class[s[a-1]]&(cUpper|cLower) != 0 {
			a--
		}
		m := b
		for m < len(s) && class[s[m]]&(cUpper|cLower) != 0 {
			m++
		}
		for b = m; b < len(s) && class[s[b]]&(cDigit|cSym) != 0; b++ {
		}
		if i-a >= 4 && class[s[a]]&cUpper != 0 && m-i > 3 && b > m && b-a <= 32 && (a == 0 || class[s[a-1]]&(cTok|cSym) == 0) && (b == len(s) || class[s[b]]&cTok == 0) && !(ordinary(s[a:i]) && ordinary(s[i+1:m])) {
			sc.add(a, b, "password", true)
		}
		i = b
	}
}
