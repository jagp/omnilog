package redact

import "strings"

// Rules for short texts only: commands, descriptions, search patterns. They look at the
// text as a whole, which would be too slow and too eager for files.

// hotWords announce that a text deals with a secret.
var hotWords = [...]string{"pass", "secret", "token", "credential", "login", "log in", "api key", "apikey", "auth", "crypt", "vault", "kinit", "-key", "env add"}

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

func (sc *scanner) short() {
	s := sc.s
	if k := strings.Index(s, "net use"); k >= 0 {
		sc.command(k, k+3)
	}
	for _, w := range [...]string{"lftp ", "ncftpput ", "ncftpget ", "psexec ", "caddy ", "ab ", "steghide ", "ccrypt ", "mc ", "composer "} {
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
	if len(s) > 1<<12 || !hot(s) {
		return
	}
	sc.fed()
	if sc.isCode() {
		return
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
			if end >= len(s) || !(s[end] == '|' && hot(s[end:min(lineBreak(s, end), end+200)]) || sub) {
				continue
			}
			for _, x := range w {
				if len(x.val) >= 6 && x.val[0] != '-' && strings.IndexAny(x.val, " %") < 0 && classesIn(x.val)&cDigit != 0 {
					sc.pipedValue(x)
				}
			}
		}
	}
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
	for _, w := range [...]string{"ogin ", "og in ", "ogged in ", "redentials ", "reds ", "uthenticate as "} {
		for n, at := 0, 0; n < 10; n++ {
			k := strings.Index(s[at:], w)
			if k < 0 {
				break
			}
			at += k + len(w)
			line := s[at:min(len(s), at+80, lineBreak(s, at))]
			for _, sep := range [...]string{" / ", " with ", "/", ":"} {
				if k := strings.Index(line, sep); k >= 0 {
					sc.loose(at+k+len(sep), clsPassword, "password")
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
	if v.ok && passwordLike(v.val) && classesIn(v.val)&cDigit != 0 && strings.IndexAny(v.val, " /:%") < 0 {
		sc.accept(v, clsPassword, ctxCode, "password")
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
		v := f[1][strings.LastIndexAny(f[1], "=: ")+1:]
		v = strings.Trim(v, `"'\`)
		if len(v) >= 6 && passwordLike(v) && classesIn(v)&cDigit != 0 && (!hot(v) || score(v) > 60) && !isRef(v, 0) && strings.IndexAny(v, `\()[]*&`) < 0 && !strings.Contains(v, phOpen) {
			p := at + len(f[0]) + 1 + strings.LastIndex(f[1], v)
			sc.add(p, p+len(v), "password", true)
		}
	}
}
