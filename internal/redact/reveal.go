package redact

import "strings"

// What the text of a field is, which its key in the event tells.
const (
	fieldAny     int8 = iota
	fieldCommand      // a shell command
	fieldPattern      // a search pattern
	fieldProse        // a description or a prompt
	fieldSecrets      // the contents of a file that holds passwords
	fieldReveal       // the output of a command whose purpose is to print a secret
	fieldEnv          // the contents of a .env file
)

func fieldOf(key string, reveal bool) int8 {
	switch key {
	case "command", "cmd", "script":
		return fieldCommand
	case "pattern", "query", "regex", "glob":
		return fieldPattern
	case "description", "prompt", "message", "title", "subject", "body":
		return fieldProse
	case "stdout", "output", "result", "content", "text", "tool_response", "":
		if reveal {
			return fieldReveal
		}
	}
	return fieldAny
}

// revealing are parts of commands that print a secret and nothing else. Words set apart by
// a space must all be there.
var revealing = [...]string{
	"pass|show", "gopass|show", "gopass|cat", "find-generic-password|-w", "find-internet-password|-w", "get|secret|base64", "get|secret|jsonpath", "get|secret|go-template", "vault|read|-field", "vault|get|-field", "vault|token", "op|read", "op|item|get", "op|get", "config:get",
	"get-secret-value", "get-parameter|decryption", "versions|access", "keyvault|show", "keys|list|-o", "auth|token", "print-access-token", "print-identity-token", "get-login-password", "pwgen", "apg", "openssl|rand", "makepasswd", "xkcdpass", "diceware", "bw|get", "lpass|show", "keyring|get",
	"secrets|get", "secret|get", "secrets|reveal", "chamber|read", "credstash|get", "secret-tool|lookup", "Get-Secret", "Get-AzKeyVaultSecret", "ConvertFrom-SecureString", "--show-secrets", "--reveal", "key:generate|--show", "wg|genkey", "wg|genpsk", "token_hex", "token_urlsafe", "token_bytes", "randomBytes", "SecureRandom", "/dev/urandom",
	"sops|--extract", "output|-raw", "credential|fill", "docker-credential", "rclone|reveal", "generate-password", "GeneratePassword", "Get-Random", "/run/secrets/", "/etc/secrets/", "serviceaccount/token", "ansible-vault|decrypt", "ansible-vault|view", "gpg|-d", "gpg|--decrypt", "age|-d", "age|--decrypt", "mkpasswd", "passwordstore",
	"keepassxc-cli|show", "kpcli", "htpasswd|-n", "htpasswd|-bn", "crypt.crypt", "bcrypt", "create|token", "oathtool", "get-session-token", "assume-role", "generate-db-auth-token", "get-access-token", "vncpasswd|-d", "cookie-secret", "generate-secret", "--show-password",
}

// reveals reports whether a command prints a secret.
func reveals(c string) bool {
	if len(c) > 4096 {
		return false
	}
next:
	for _, p := range revealing {
		at := 0
		for p != "" {
			w := p
			if k := strings.IndexByte(p, '|'); k >= 0 {
				w, p = p[:k], p[k+1:]
			} else {
				p = ""
			}
			for {
				k := strings.Index(c[at:], w)
				if k < 0 {
					continue next
				}
				at += k + len(w)
				whole := (at-len(w) == 0 || !isAlnum(c[at-len(w)-1]) || !isAlnum(w[0])) && (at == len(c) || !(isAlnum(c[at]) || c[at] == '-') || w[len(w)-1] == '/' || w == "secret" || w == "secrets" || w == "base64" || w == "-w" || w == "-d")
				if whole {
					break
				}
			}
		}
		return true
	}
	// echo $PASSWORD, printenv DB_PASSWORD, cat token.txt, grep PASSWORD .env | cut -d= -f2
	w, _ := shellWords(c, 0, nil)
	for i := range w {
		switch v := w[i].val; v {
		case "echo", "printenv", "printf", "cat", "head", "type", "less", "tail", "Get-Content", "Write-Output", "Write-Host", "bat", "xxd", "strings":
			for _, x := range w[i+1:] {
				t := strings.Trim(x.val, "${}\"'")
				t = strings.TrimPrefix(t, "env:")
				if k := strings.LastIndexByte(t, '/'); k >= 0 {
					t = t[k+1:]
				}
				if k := strings.IndexByte(t, '.'); k > 0 && len(t)-k <= 5 {
					t = t[:k]
				}
				t = strings.TrimLeft(t, ".")
				if len(t) > 0 && classify(t) >= clsToken && (x.val[0] == '$' || v != "echo" && v != "printf") {
					return true
				}
			}
		case "grep", "awk", "sed":
			return hot(c) && (strings.Contains(c, "cut ") || strings.Contains(c, "awk") || strings.Contains(c, "sed ") || strings.Contains(c, "-oP") || strings.Contains(c, "grep -o") || strings.Contains(c, "tr "))
		}
	}
	return false
}

// revealed takes the lines that such a command prints.
func (sc *scanner) revealed() {
	s := sc.s
	for p, n := 0, 0; p < len(s) && n < 40; n++ {
		q := lineBreak(s, p)
		a, b := p, q
		p = q + 1
		for a < b && s[a] <= ' ' {
			a++
		}
		for b > a && s[b-1] <= ' ' {
			b--
		}
		l := s[a:b]
		if len(l) < 4 || len(l) > 4096 || strings.Contains(l, phOpen) || strings.HasPrefix(l, "-----") || isPath(l) || commonWord(l) || allSame(l) {
			continue
		}
		words := strings.Count(l, " ") + 1
		if words == 1 {
			if !(letters(l) && ordinary(l) && len(l) < 12) {
				sc.add(a, b, "secret", !ordinary(l))
			}
			continue
		}
		if k := strings.IndexAny(l, ":="); k > 0 && k < 40 || ordinary(l) || trouble(l) {
			continue
		}
		if words <= 8 && n < 3 && !strings.Contains(l, "  ") {
			sc.add(a, b, "secret", true)
			continue
		}
		for x := a; x < b; { // pwgen prints a table
			for x < b && s[x] == ' ' {
				x++
			}
			y := x
			for y < b && s[y] != ' ' {
				y++
			}
			if v := s[x:y]; len(v) >= 6 && classesIn(v)&cDigit != 0 && classesIn(v)&(cUpper|cLower) != 0 && !ordinary(v) {
				sc.add(x, y, "secret", true)
			}
			x = y
		}
	}
}

// trouble reports whether a line is an error message rather than a secret.
func trouble(l string) bool {
	l = lowerOf(l)
	for _, w := range [...]string{"error", "not found", "fail", "denied", "cannot", "can't", "no such", "usage", "invalid", "warning", "please", "unable", "must ", "expired"} {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}

// refer remembers the names that stand where a secret should: TOKEN="$A$B", -p "$P".
func (sc *scanner) refer(v string) {
	if len(v) <= 200 && strings.IndexAny(v, "(;<>") < 0 && len(sc.refs) < 24 && sc.depth == 0 && !sc.lite {
		sc.refs = append(sc.refs, v)
	}
}

// trace finds what those names were given in the same text.
func (sc *scanner) trace() {
	s := sc.s
	for _, v := range sc.refs {
		for a, n := 0, 0; a < len(v) && n < 6; {
			b := a
			for b < len(v) && (isAlnum(v[b]) || v[b] == '_') {
				b++
			}
			id := v[a:b]
			start := a
			a = b + 1
			if id == "" || class[id[0]]&cDigit != 0 || len(id) > 40 || start > 0 && v[start-1] == '.' || len(id) > 1 && (inList(plainWords, id) || classify(id) >= clsToken) {
				continue
			}
			n++
			if k := strings.Index(s, "for "+id+" in "); k >= 0 { // for p in a b c
				w, _ := shellWords(s, k+len(id)+8, nil)
				for _, x := range w {
					if len(x.val) >= 4 && acceptLiteral(x.val, true) && strings.IndexAny(x.val, "$*{") < 0 {
						sc.addArg(x, 0, clsPassword, "password")
					}
				}
			}
			for at, k := 0, 0; k < 60; k++ {
				x := strings.Index(s[at:], id)
				if x < 0 {
					break
				}
				p := at + x
				at = p + len(id)
				if p > 0 && (isAlnum(s[p-1]) || strings.IndexByte("_-./", s[p-1]) >= 0) {
					continue
				}
				q := at
				for q < len(s) && s[q] == ' ' && q-at < 20 {
					q++
				}
				switch {
				case after(s, q, ":="):
					q += 2
				case after(s, q, "=") && !after(s, q, "=="):
					q++
				default:
					continue
				}
				for q < len(s) && s[q] == ' ' && q-at < 30 {
					q++
				}
				if q >= len(s) || s[q] == '\n' || q > at+1 && !isQuote(s[q]) {
					continue
				}
				y := sc.extract(q, ctxTight)
				if y.ok && acceptLiteral(y.val, false) && strings.IndexByte(y.val, ' ') < 0 && (y.q != 0 || v[0] == '$' && strings.IndexAny(y.val, "().,;<>[]/") < 0) {
					sc.literal(y, false)
				}
			}
		}
	}
}

// printables returns binary data with every byte that is not text turned into a line break,
// so that positions stay the same. The length in front of a string in a Java class becomes
// a carriage return.
func printables(b []byte) string {
	var o strings.Builder
	o.Grow(len(b))
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c == 0 && i > 0 && b[i-1] == 1 && i+1 < len(b) && b[i+1] >= 4 { // tag 1, two bytes of length
			n := int(b[i+1])
			if i+2+n <= len(b) && printable(b[i+2:i+2+n]) {
				o.WriteString("\n\r")
				i++
				continue
			}
		}
		if c < 0x20 && c != '\t' || c >= 0x7f {
			c = '\n'
		}
		o.WriteByte(c)
	}
	return o.String()
}

// below takes the value that follows a name in the strings of a binary file.
func (sc *scanner) below(p, cls int, kind string) {
	s := sc.s
	q := p
	for q < len(s) && q-p < 8 && (s[q] == '\n' || s[q] == '\r') {
		q++
	}
	if q >= len(s) || q == p {
		return
	}
	e := q
	for e < len(s) && e-q < 512 && s[e] >= ' ' {
		e++
	}
	v := s[q:e]
	if len(v) < 6 || ordinary(v) && codeStrength(v) == 0 || strings.IndexAny(v, " ()<>;/%") >= 0 && !weakRandom(v) || isPath(v) {
		return
	}
	if s[q-1] == '\r' || cls >= clsPassword && codeStrength(v) > 0 && strings.IndexByte(v, '_') < 0 && classesIn(v)&(cUpper|cLower) != 0 || classesIn(v)&cDigit != 0 && weakRandom(v) && !strings.Contains(v, "_") || strongPassword(v) {
		if _, ok := acceptValue(cls, v, '"', ctxData); ok {
			sc.add(q, e, kind, true)
		}
	}
}

// special formats of short files and commands that only their lines tell.
func (sc *scanner) lines() {
	s := sc.s
	if k := strings.Index(s, "WIFI:"); k >= 0 {
		for _, w := range [...]string{";P:", ":P:"} {
			if x := strings.Index(s[k:min(len(s), k+300)], w); x >= 0 {
				x += k + 3
				if e := strings.IndexByte(s[x:min(len(s), x+100)], ';'); e >= 4 && !strings.Contains(s[x:x+e], phOpen) {
					sc.add(x, x+e, "password", true)
				}
			}
		}
	}
	for _, w := range [...]string{`: PSK "`, `: EAP "`, `: XAUTH "`, `: NTLM "`, `: PIN "`} { // ipsec.secrets
		if !sc.grams.has(w) {
			continue
		}
		for at := 0; ; {
			k := strings.Index(s[at:], w)
			if k < 0 {
				break
			}
			at += k + len(w)
			if e := closeQuote(s, at, '"', 0); e > at && !strings.Contains(s[at:e], phOpen) {
				sc.add(at, e, "password", e-at >= 6)
			}
		}
	}
	for _, w := range [...]string{"sp_addlogin ", "sp_addlinkedsrvlogin ", "sp_password "} {
		if !sc.grams.has(w) {
			continue
		}
		if k := strings.Index(s, w); k >= 0 {
			lits, n := sc.literals(k + len(w))
			if n = min(n, len(lits)) - 1; n >= 1 && w == "sp_addlogin " {
				n = 1
			}
			if n >= 1 && lits[n].ok {
				sc.literal(lits[n], true)
			}
		}
	}
	for _, w := range [...]string{"PRAGMA key", "pragma key", "PRAGMA rekey", "PRAGMA hexkey"} { // SQLCipher
		if !sc.grams.has(w) {
			continue
		}
		if k := strings.Index(s, w); k >= 0 {
			k += len(w)
			if q := strings.IndexAny(s[k:min(len(s), k+8)], "'\""); q >= 0 {
				if v := sc.extract(k+q, ctxData); v.ok {
					sc.literal(v, true)
				}
			}
		}
	}
	for _, w := range [...]string{"AUTH ", "PASS "} { // redis, FTP and mail protocols
		for at, n := 0, 0; n < 20 && sc.grams.has(w); n++ {
			k := strings.Index(s[at:], w)
			if k < 0 {
				break
			}
			at += k + len(w)
			if k := at - len(w); k > 0 && class[s[k-1]]&(cTok|cSym) != 0 && !(s[k-1] == 'n' && k > 1 && s[k-2] == '\\') {
				continue
			}
			e := at
			for e < len(s) && class[s[e]]&(cAlnum|cSym) != 0 || e < len(s) && (s[e] == '-' || s[e] == '_') {
				e++
			}
			if v := s[at:e]; len(v) >= 5 && !ordinary(v) && !hashAlgo(v) && (e == len(s) || strings.IndexByte("\r\n\\'\"", s[e]) >= 0) && !inList(" PLAIN LOGIN CRAM-MD5 XOAUTH2 OAUTHBEARER NTLM GSSAPI DIGEST-MD5 ", v) {
				sc.add(at, e, "password", len(v) >= 6)
			}
		}
	}
	if k := strings.Index(s, `login "`); k >= 0 && (k == 0 || s[k-1] <= ' ') {
		sc.call(k + 5)
	}
	for _, w := range [...]string{"&& p == ", "&& p === ", "&& password == ", "and p == "} { // user == "admin" && p == "x"
		if !sc.grams.has(w) {
			continue
		}
		if k := strings.Index(s, w); k >= 0 {
			if v := sc.extract(k+len(w), ctxCode); v.ok && v.q != 0 {
				sc.literal(v, false)
			}
		}
	}
	for _, w := range [...]string{`"admin", `, `'admin', `, `"root", `, `'root', `, `"sa", `, `"administrator", `} { // ("admin", "x")
		for at, n := 0, 0; n < 20 && sc.grams.has(w); n++ {
			k := strings.Index(s[at:], w)
			if k < 0 {
				break
			}
			at += k + len(w)
			if at < len(s) && s[at] == w[0] {
				if v := sc.extract(at, ctxCode); v.ok && strings.IndexByte(v.val, ' ') < 0 && !(v.e+1 < len(s) && s[v.e+1] == ':') && (loaded(v.val) || classesIn(v.val)&cDigit != 0 && !ordinary(v.val)) {
					sc.literal(v, false)
				}
			}
		}
	}
	if sc.grams.has("&p=") { // ?u=bob&p=x
		if k := strings.Index(s, "&p="); k > 0 {
			q := k
			for q > 0 && k-q < 300 && class[s[q-1]]&cBreak == 0 {
				q--
			}
			if u := s[q:k]; strings.Contains(u, "?u=") || strings.Contains(u, "?user=") || strings.Contains(u, "?username=") || strings.Contains(u, "&u=") || strings.Contains(u, "&user=") {
				e := k + 3
				for e < len(s) && class[s[e]]&cBreak == 0 && s[e] != '&' && s[e] != '#' {
					e++
				}
				if v := s[k+3 : e]; len(v) >= 4 && classesIn(v)&(cUpper|cLower) != 0 && !isRef(v, 0) {
					sc.add(k+3, e, "password", len(v) >= 6)
				}
			}
		}
	}
	if k := strings.IndexByte(s, '\n'); k > 1 && k < 60 && len(s)-k < 80 && strings.IndexByte(s[:k], ' ') < 0 { // a file of two lines: name, password
		if v := strings.TrimSpace(s[k:]); strangeWords(v) || len(v) >= 8 && classesIn(v)&(cUpper|cLower|cDigit) == cUpper|cLower|cDigit && strings.IndexAny(v, " \n./:=(){}\"'<>,") < 0 && !ordinary(v) {
			a := k + strings.Index(s[k:], v)
			sc.add(a, a+len(v), "password", true)
		}
	}
	ftp := strings.Contains(s, "ftp")
	if !ftp && !sc.grams.has("chpasswd") && !strings.Contains(s, " * ") && !strings.Contains(s, " on >") {
		return
	}
	list := 0
	for p := 0; p < len(s); {
		q := lineBreak(s, p)
		l := strings.TrimRight(s[p:q], "\r")
		at := p
		p = q + 1
		if strings.Contains(l, "chpasswd") {
			list = 14
			continue
		}
		t := strings.TrimLeft(l, " \t-")
		if list > 0 { // name:password
			list--
			if k := strings.IndexByte(t, ':'); k > 0 && k+3 < len(t) && t[k+1] != ' ' && letters(strings.Trim(t[:k], "0123456789")) && strings.IndexByte(t, ' ') < 0 && t[k+1:] != "RANDOM" && !isRef(t[k+1:], 0) && !strings.Contains(t, phOpen) {
				x := at + len(l) - len(t) + k + 1
				sc.add(x, at+len(l), "password", len(t)-k > 6)
			}
			continue
		}
		if ftp && (strings.HasPrefix(t, "user ") || strings.HasPrefix(t, "quote user ")) && len(t) < 100 { // ftp: user bob x
			if f := strings.Fields(t); len(f) >= 3 && !isRef(f[len(f)-1], 0) && !strings.Contains(t, phOpen) {
				v := f[len(f)-1]
				sc.add(at+strings.LastIndex(l, v), at+strings.LastIndex(l, v)+len(v), "password", len(v) >= 6)
			}
		}
		if k := strings.Index(l, " on >"); k > 0 && strings.HasPrefix(t, "user ") { // redis.conf
			x := at + k + 5
			e := x
			for e < q && s[e] > ' ' {
				e++
			}
			if e-x >= 4 && !strings.Contains(s[x:e], phOpen) {
				sc.add(x, e, "password", e-x >= 6)
			}
		}
		if q := strings.LastIndexAny(l[:max(0, strings.Index(l, " * "))], "\"'"); q >= 0 { // echo "bob * x *" >> chap-secrets
			at, l = at+q+1, strings.TrimRight(l[q+1:], " ")
			if e := strings.IndexAny(l, "\"'"); e > 0 {
				l = l[:e]
			}
		}
		if strings.Contains(l, " * ") && len(l) < 200 { // chap-secrets: client server secret address
			f := strings.Fields(l)
			if len(f) >= 3 && len(f) <= 4 && f[1] == "*" && len(f[2]) >= 4 && f[0][0] != '*' && strings.IndexByte("#/=<*%.", f[0][0]) < 0 && (len(f) == 4 || hot(l) || strings.Contains(s, "secret")) && (len(f) == 3 || f[3] == "*" || classesIn(f[3])&(cUpper|cLower) == 0) && !strings.Contains(f[2], phOpen) && !ordinary(f[2]) {
				x := at + strings.Index(l, " "+f[2]) + 1
				v := strings.Trim(f[2], `"`)
				x += strings.Index(f[2], v)
				sc.add(x, x+len(v), "password", true)
			}
		}
	}
}

// fileField tells from the name of a file what its contents are.
func fileField(p string) int8 {
	if p == "" || len(p) > 1024 {
		return fieldAny
	}
	base := lowerOf(p[strings.LastIndexAny(p, `/\\`)+1:])
	if strings.HasPrefix(base, ".env") || strings.HasSuffix(base, ".env") || base == ".flaskenv" || base == ".dev.vars" || strings.HasPrefix(base, "env.") && strings.IndexByte(base[4:], '.') < 0 && !inList(" ts js go py rb rs mjs cjs md d php java kt h c ", base[4:]) || base == "environment" {
		return fieldEnv
	}
	if secretsFile(p) {
		return fieldSecrets
	}
	return fieldAny
}

// secretsFile reports whether the contents of the file named p are passwords.
func secretsFile(p string) bool {
	p = p[strings.LastIndexAny(p, `/\\`)+1:]
	k := strings.LastIndexByte(p, '.')
	if k > 0 && !inList(" txt conf key secret secrets pass pwd cred creds cfg ini psk pap lst list dat pin token password passwd ", lowerOf(p[k+1:])) {
		return false
	}
	l := lowerOf(p)
	if secretFile(p) || strings.Contains(l, "psk") || strings.Contains(l, "login") || strings.Contains(l, "_pin") {
		return true
	}
	if k > 0 {
		p = p[:k]
	}
	p = strings.TrimLeft(p, ".")
	all, _, joined := senses(p)
	return classify(p) >= clsSecret || all&lexD != 0 && !joined // unlock.txt
}

// alone takes the only line of a file whose name says that it is a secret, whatever it is.
func (sc *scanner) alone() bool {
	s := strings.TrimSpace(sc.s)
	if len(s) < 4 || len(s) > 300 || strings.IndexAny(s, "\n<>{}") >= 0 || strings.Contains(s, phOpen) || s[0] == '#' || isRef(s, 0) || isPath(s) || commonWord(s) || strings.Contains(s, "://") || strings.Count(s, " ") > 11 || strings.IndexByte(s, ' ') > 0 && (trouble(s) || strings.HasSuffix(s, ".") || strings.HasSuffix(s, ":")) {
		return false
	}
	a := strings.Index(sc.s, s)
	if k := strings.IndexAny(s, "=:"); k > 0 && letters(s[:k]) && k < len(s)-1 { // name: value, user:value
		if n := len(s) - len(strings.TrimLeft(s[k+1:], " \"'")); n < len(s) {
			sc.add(a+n, a+len(strings.TrimRight(s, "\"'")), "password", true)
		}
		return true
	}
	sc.add(a, a+len(s), "password", true)
	return true
}

// settings takes the values of a .env file but for those that are plainly harmless.
func (sc *scanner) settings() {
	s := sc.s
	for p, n := 0, 0; p < len(s) && n < 600; n++ {
		q := lineBreak(s, p)
		l := s[p:q]
		at := p
		p = q + 1
		k := strings.IndexByte(l, '=')
		if k <= 0 || strings.TrimSpace(l)[0] == '#' {
			continue
		}
		name := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l[:k]), "export "))
		if strings.IndexAny(name, " ()\"'") >= 0 {
			continue
		}
		a, b := k+1, len(l)
		for a < b && l[a] <= ' ' {
			a++
		}
		if a < b && isQuote(l[a]) {
			e := closeQuote(l, a+1, l[a], 0)
			if e < 0 {
				continue
			}
			a, b = a+1, e
		} else {
			if x := strings.Index(l[a:b], " #"); x >= 0 {
				b = a + x
			}
			for b > a && l[b-1] <= ' ' {
				b--
			}
		}
		v := l[a:b]
		if len(v) < 4 || isRef(v, 0) || isPath(v) || strings.Contains(v, phOpen) || strings.Contains(v, "://") || commonWord(v) || allSame(v) {
			continue
		}
		cls := classify(name)
		if cls < clsSecret {
			c := classesIn(v)
			all, last, _ := senses(name)
			if last&lexX != 0 || !(last&lexW != 0 && strings.IndexByte(name, '_') > 0 && lettersOnly(v) && !ordinary(v)) && all&lexP == 0 && (ordinary(v) || c&(cUpper|cLower) == 0 && (len(v) < 7 || strings.IndexAny(v, ".:") > 0) || strings.IndexByte(v, '@') > 0 && strings.IndexByte(v, '.') > 0) ||
				!strongPassword(v) && !weakRandom(v) && (strings.IndexAny(v, "/,") >= 0 || strings.Count(v, ".") > 1 || strings.IndexByte(v, ' ') >= 0 || knownSetting(name) || letters(v)) {
				continue
			}
		} else if trouble(v) || publicID(v) {
			continue
		}
		sc.add(at+a, at+b, "password", true)
	}
}

// knownSetting reports whether the last word of a name says that its value is no secret.
func knownSetting(name string) bool {
	l := lowerOf(name[strings.LastIndexAny(name, "_-.")+1:])
	return isOther(l) || inList(" region zone domain server email mail from sender lang language locale tz timezone color colour theme level debug db database schema prefix suffix tag image arch platform os cluster namespace project app stage site origin origins branch driver engine dialect timeout interval retries workers threads concurrency memory cpu title topic queue table release build team ", l)
}

// listed takes the last word of each line of such a file.
func (sc *scanner) listed() {
	s := sc.s
	if sc.alone() {
		return
	}
	for p, n := 0, 0; p < len(s) && n < 400; n++ {
		q := lineBreak(s, p)
		b := q
		for b > p && s[b-1] <= ' ' {
			b--
		}
		a := b
		for a > p && s[a-1] > ' ' && strings.IndexByte("=:", s[a-1]) < 0 {
			a--
		}
		first := s[p] == '#' || s[p] == ';' || s[p] == '['
		single := a == p
		p = q + 1
		v := strings.Trim(s[a:b], "\"'")
		if first || len(v) < 5 && !(len(v) == 4 && classesIn(v)&(cUpper|cLower) == 0 && classesIn(v)&cDigit != 0) || strings.Contains(v, phOpen) || isRef(v, 0) || isPath(v) || ordinary(v) && codeStrength(v) == 0 || strings.Contains(v, "://") || strings.IndexAny(v, "<>(){}") >= 0 || !single && letters(v) && strings.IndexByte(v, '-') < 0 && strings.Count(s[lineBefore(s, a):b], " ") > 3 {
			continue
		}
		a += strings.Index(s[a:b], v)
		sc.add(a, a+len(v), "password", true)
	}
}
