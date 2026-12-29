package redact

import "strings"

// tool says where a command takes a secret on its command line.
type tool struct {
	names    string // " a b "
	attached string // flags with the value right behind, as in -pSECRET
	flags    string // flags with the value in the next word
	needs    string // a word that must also be present
	pair     bool   // the value is user:password (or user%password)
}

var tools = [...]tool{
	{names: " mysql mysqldump mysqladmin mysqlimport mysqlsh mysqlcheck mysqlpump mysqlslap mysqlshow mariadb mariadb-dump mariadb-admin mycli ", attached: " -p "},
	{names: " sshpass ", attached: " -p ", flags: " -p "},
	{names: " docker podman helm az oc nerdctl buildah skopeo crane oras regctl ", flags: " -p ", attached: " -p ", needs: "login"},
	{names: " twine cf mongo mongosh mongodump mongorestore mongoexport mongoimport influx ", flags: " -p "},
	{names: " redis-cli valkey-cli redis-benchmark ", flags: " -a "},
	{names: " curl ", flags: " -u -U --user --proxy-user ", attached: " -u -U ", pair: true},
	{names: " http https xh ", flags: " -a --auth ", pair: true},
	{names: " smbclient rpcclient smbmap net ", flags: " -U ", pair: true},
	{names: " ldapsearch ldapadd ldapmodify ldapdelete ldapwhoami ldappasswd ldapcompare ", flags: " -w -s ", attached: " -w "},
	{names: " openssl ", flags: " -k -K "},
	{names: " zip unzip ", flags: " -P ", attached: " -P "},
	{names: " 7z 7za 7zz rar unrar ", attached: " -p -hp "},
	{names: " sqlcmd bcp osql ipmitool ", flags: " -P ", attached: " -P "},
	{names: " security ", flags: " -w -p "},
	{names: " useradd usermod ", flags: " -p "},
	{names: " snmpget snmpwalk snmpset snmpbulkwalk ", flags: " -c -A -X "},
	{names: " mosquitto_pub mosquitto_sub ", flags: " -P "},
	{names: " ssh-keygen ", flags: " -N -P "},
	{names: " ncftpput ncftpget psexec ", flags: " -p "},
	{names: " lftp ", flags: " -u ", pair: true},
	{names: " doctl ", flags: " -t ", needs: "auth"},
	{names: " ab ", flags: " -A -P ", pair: true},
	{names: " steghide ", flags: " -p "},
	{names: " ccrypt ", flags: " -K "},
	{names: " caddy ", flags: " --plaintext "},
	{names: " mkpasswd cargo ansible-vault sqlplus sqlcl mc composer ", flags: ""},
	{names: " wpa_passphrase ", flags: ""},
	{names: " vault ", needs: "login"},
	{names: " rabbitmqctl ", flags: ""},
	{names: " htpasswd ", flags: ""},
	{names: " net ", flags: ""},
}

// isTool reports whether name is in tools (TestTools checks that).
func isTool(name string) bool {
	switch name {
	case "7z", "7za", "7zz", "ab", "steghide", "ccrypt", "ansible-vault", "az", "bcp", "buildah", "caddy", "cargo", "cf", "composer", "crane",
		"curl", "docker", "doctl", "helm", "htpasswd", "http", "https", "influx", "ipmitool", "ldapadd",
		"ldapcompare", "ldapdelete", "ldapmodify", "ldappasswd", "ldapsearch", "ldapwhoami", "lftp", "mariadb",
		"mariadb-admin", "mariadb-dump", "mc", "mkpasswd", "mongo", "mongodump", "mongoexport", "mongoimport",
		"mongorestore", "mongosh", "mosquitto_pub", "mosquitto_sub", "mycli", "mysql", "mysqladmin", "mysqlcheck",
		"mysqldump", "mysqlimport", "mysqlpump", "mysqlsh", "mysqlshow", "mysqlslap", "ncftpget", "ncftpput",
		"nerdctl", "net", "oc", "openssl", "oras", "osql", "podman", "psexec", "rabbitmqctl", "rar",
		"redis-benchmark", "redis-cli", "regctl", "rpcclient", "security", "skopeo", "smbclient", "smbmap",
		"snmpbulkwalk", "snmpget", "snmpset", "snmpwalk", "sqlcl", "sqlcmd", "sqlplus", "ssh-keygen", "sshpass",
		"twine", "unrar", "unzip", "useradd", "usermod", "valkey-cli", "vault", "wpa_passphrase", "xh", "zip":
		return true
	}
	return false
}

type shellWord struct {
	s, e int
	val  string
}

// shellWords splits the command that starts at p, up to its end.
func shellWords(s string, p int, out []shellWord) ([]shellWord, int) {
	lim := min(len(s), p+4096)
	for p < lim && len(out) < 64 {
		c := s[p]
		if c == ' ' || c == '\t' {
			p++
			continue
		}
		if c == '\\' && p+1 < lim && (s[p+1] == '\n' || s[p+1] == '\r') {
			p += 2
			continue
		}
		if c == '\n' || class[c]&cShell != 0 && strings.IndexByte(";|&)`", c) >= 0 {
			break
		}
		if c == '\\' && p+1 < lim && isQuote(s[p+1]) && len(out) == 0 {
			break
		}
		a := p
		var b strings.Builder
		plain := true
	word:
		for p < lim {
			switch c := s[p]; {
			case c <= ' ':
				break word
			case class[c]&cShell == 0:
				if !plain {
					b.WriteByte(c)
				}
				p++
			case strings.IndexByte(";|&)`", c) >= 0:
				break word
			case c == '\'' || c == '"':
				q := closeQuote(s, p+1, c, 0)
				if q < 0 { // the end of a string this command stands in
					break word
				}
				if plain {
					b.WriteString(s[a:p])
					plain = false
				}
				b.WriteString(s[p+1 : q])
				p = q + 1
			case c == '\\' && p+1 < lim:
				if s[p+1] == '\n' || isQuote(s[p+1]) && inString(s, a) {
					break word
				}
				if plain {
					b.WriteString(s[a:p])
					plain = false
				}
				b.WriteByte(s[p+1])
				p += 2
			default:
				if !plain {
					b.WriteByte(c)
				}
				p++
			}
		}
		p = min(p, lim)
		if p == a {
			break
		}
		v := s[a:p]
		if !plain {
			v = b.String()
		}
		out = append(out, shellWord{a, p, v})
	}
	return out, p
}

// addArg marks the part of word w from byte `from` of its value on.
func (sc *scanner) addArg(w shellWord, from int, cls int, kind string) {
	s := sc.s
	if from >= len(w.val) {
		return
	}
	v := w.val[from:]
	raw := s[w.s:w.e]
	q := byte(0)
	if raw != w.val {
		q = '\''
	}
	if len(v) < 40 && strings.IndexByte(v, '$') >= 0 {
		sc.refer(v)
	}
	if len(v) < 2 || strings.HasPrefix(v, "$") && isRef(v, q) || isRef(v, q) && strings.IndexByte(raw, '"') < 0 && q == 0 || isRef(v, '\'') || strings.Contains(v, phOpen) {
		return
	}
	sp := span{kind: kind, global: len(v) >= 6}
	if k := strings.LastIndex(raw, v); k >= 0 {
		sp.s, sp.e = w.s+k, w.s+k+len(v)
	} else {
		// Quoting inside the word: take the word, but for a plain start.
		pre := from
		if pre > len(raw) || raw[:pre] != w.val[:pre] {
			pre = 0
		}
		sp.s, sp.e, sp.val = w.s+pre, w.e, v
		if pre == 0 && isQuote(raw[0]) && raw[len(raw)-1] == raw[0] && len(raw) > 2 {
			sp.s, sp.e = w.s+1, w.e-1
		}
	}
	sc.spans = append(sc.spans, sp)
}

func after(s string, a int, w string) bool { return a <= len(s) && strings.HasPrefix(s[a:], w) }

// command handles tools that take secrets in their own way. s[a:b] is a lower-case word
// followed by a space.
func (sc *scanner) command(a, b int) {
	s := sc.s
	name := s[a:b]
	if a > 0 && strings.IndexByte(" \n\t;|&(`\"'/=", s[a-1]) < 0 && !(a > 1 && s[a-2] == '\\') {
		return
	}
	switch name {
	case "sudo", "chpasswd", "passwd", "cryptsetup", "kinit":
		if name != "sudo" || strings.Contains(s[b:min(len(s), b+80)], "-S") || strings.Contains(s[b:min(len(s), b+80)], "--stdin") {
			sc.piped(a, b)
		}
		if name != "sudo" {
			return
		}
	case "secret", "secrets", "variable":
		if after(s, b, " set ") || after(s, b, " put ") || strings.HasSuffix(s[:a], "create ") || after(s, b, " create ") || after(s, b, " versions add ") {
			sc.piped(a, b)
			words, _ := shellWords(s, b, make([]shellWord, 0, 16))
			for i, w := range words {
				if i > 0 && (words[i-1].val == "-b" || words[i-1].val == "--body" || words[i-1].val == "--secret-string" || words[i-1].val == "--value") {
					sc.addArg(w, 0, clsPassword, "secret")
				} else if k := strings.IndexByte(w.val, '='); k > 0 && w.val[0] != '-' && k+1 < len(w.val) {
					sc.addArg(w, k+1, clsPassword, "secret")
				} else if strings.HasPrefix(w.val, "--body=") {
					sc.addArg(w, 7, clsPassword, "secret")
				} else if strings.HasPrefix(w.val, "--from-literal=") {
					if k := strings.IndexByte(w.val[15:], '='); k > 0 {
						sc.addArg(w, 16+k, clsPassword, "secret")
					}
				} else if strings.HasPrefix(w.val, "--docker-password=") {
					sc.addArg(w, 18, clsPassword, "password")
				}
			}
			return
		}
	case "user-secrets":
		if words, _ := shellWords(s, b, nil); len(words) >= 3 && words[0].val == "set" {
			sc.addArg(words[2], 0, clsPassword, "secret")
		}
		return
	}
	if !isTool(name) {
		return
	}
	var store [24]shellWord
	words, end := shellWords(s, b, store[:0])
	sc.cmdDone = end
	sc.toolArgs(name, words)
	if strings.Contains(s[b:end], "-stdin") {
		sc.piped(a, b)
	}
}

func (sc *scanner) toolArgs(name string, words []shellWord) {
	has := func(w string) bool {
		for _, x := range words {
			if x.val == w {
				return true
			}
		}
		return false
	}
	plain := func() (out []shellWord) { // words that are not flags
		for _, w := range words {
			if w.val != "" && w.val[0] != '-' {
				out = append(out, w)
			}
		}
		return
	}
	last := func(p []shellWord, n int, w string) { // the last of at least n words, the first being w
		if len(p) >= n && (w == "" || p[0].val == w) {
			sc.addArg(p[len(p)-1], 0, clsPassword, "password")
		}
	}
	switch name {
	case "mkpasswd":
		if p := plain(); len(p) > 0 && !strings.HasPrefix(p[len(p)-1].val, "sha") && !strings.HasPrefix(p[len(p)-1].val, "yes") {
			last(p, 1, "")
		}
		return
	case "cargo":
		last(plain(), 2, "login")
		return
	case "mc":
		if p := plain(); len(p) >= 6 && p[0].val == "alias" {
			last(p[:6], 6, "alias")
		}
		return
	case "composer":
		if p := plain(); len(p) >= 4 && p[0].val == "config" && strings.HasPrefix(p[1].val, "http-basic") {
			last(p, 4, "config")
		}
		return
	case "ansible-vault":
		if p := plain(); len(p) >= 2 && p[0].val == "encrypt_string" {
			sc.addArg(p[1], 0, clsPassword, "secret")
		}
		return
	case "sqlplus", "sqlcl":
		for _, w := range words {
			if a, b := strings.IndexByte(w.val, '/'), strings.LastIndexByte(w.val, '@'); a > 0 && b > a+1 {
				if k := strings.Index(sc.s[w.s:w.e], w.val[a:b]); k >= 0 && !isRef(w.val[a+1:b], 0) {
					sc.add(w.s+k+1, w.s+k+b-a, "password", b-a > 6)
				}
			}
		}
		return
	case "wpa_passphrase":
		if len(words) >= 2 {
			sc.addArg(words[1], 0, clsPassword, "password")
		}
		return
	case "vault":
		if p := plain(); len(p) == 2 && p[0].val == "login" && strings.IndexByte(p[1].val, '=') < 0 {
			sc.addArg(p[1], 0, clsPassword, "vault-token")
		}
		return
	case "rabbitmqctl":
		if p := plain(); len(p) >= 3 && (p[0].val == "add_user" || p[0].val == "change_password" || p[0].val == "authenticate_user") {
			sc.addArg(p[2], 0, clsPassword, "password")
		}
		return
	case "htpasswd":
		if p := plain(); len(p) >= 2 && shortFlag(words, 'b') {
			sc.addArg(p[len(p)-1], 0, clsPassword, "password")
		}
		return
	case "openssl":
		for _, w := range words {
			if strings.HasPrefix(w.val, "pass:") {
				sc.addArg(w, 5, clsPassword, "password")
			} else if strings.HasPrefix(w.val, "env:") {
				sc.refer("$" + w.val[4:])
			}
		}
		if len(words) >= 2 && words[0].val == "passwd" {
			if l := words[len(words)-1]; l.val[0] != '-' && l.val != "stdin" {
				sc.addArg(l, 0, clsPassword, "password")
			}
		}
	case "net":
		if p := plain(); len(p) >= 3 && p[0].val == "user" && p[2].val[0] != '/' {
			sc.addArg(p[2], 0, clsPassword, "password")
		} else if len(p) >= 3 && p[0].val == "use" {
			for i, w := range p[2:] { // net use Z: \\host\share [password] [/user:name]
				if (strings.HasPrefix(p[i+1].val, "\\") || strings.HasPrefix(p[i+1].val, "/user:")) && w.val[0] != '/' && w.val[0] != '*' {
					sc.addArg(w, 0, clsPassword, "password")
				}
			}
		}
	}
	if name == "curl" {
		for j, w := range words {
			if j > 0 && (words[j-1].val == "-b" || words[j-1].val == "--cookie") {
				if k := strings.IndexByte(w.val, '='); k > 0 && strings.IndexByte(w.val, ';') < 0 && len(w.val)-k > 4 {
					sc.addArg(w, k+1, clsPassword, "cookie")
				}
			}
		}
	}
	for i := range tools {
		t := &tools[i]
		if !inList(t.names, name) || t.needs != "" && !has(t.needs) {
			continue
		}
		for j, w := range words {
			from := -1
			v := w.val
			if j > 0 && len(words[j-1].val) >= 2 && words[j-1].val[0] == '-' && inList(t.flags, words[j-1].val) {
				from = 0
			} else if len(v) > 2 && v[0] == '-' {
				if len(v) > 2 && v[1] != '-' && inList(t.attached, v[:2]) {
					from = 2
				} else if len(v) > 3 && inList(t.attached, v[:3]) {
					from = 3
				} else if k := strings.IndexByte(v, '='); k > 2 && inList(t.flags, v[:k]) {
					from = k + 1
				}
			}
			if from < 0 {
				continue
			}
			if t.pair {
				k := strings.IndexAny(v[from:], ":%,")
				if k < 0 {
					if len(v)-from >= 16 && weakRandom(v[from:]) {
						sc.addArg(w, from, clsPassword, "password")
					}
					continue
				}
				if k > 0 && from+k+1 == len(v) { // curl -u TOKEN:
					if u := v[from : from+k]; weakRandom(u) || passwordLike(u) && len(u) >= 16 {
						sc.spans = append(sc.spans, span{s: w.s + strings.Index(sc.s[w.s:w.e], u), e: w.s + strings.Index(sc.s[w.s:w.e], u) + len(u), kind: "token", global: true})
					}
					continue
				}
				from += k + 1
			}
			if name == "docker" && len(v) < 24 && strings.IndexByte(v, ':') > 0 && classesIn(v)&(cUpper|cLower) == 0 {
				continue // -p 8080:80
			}
			sc.addArg(w, from, clsPassword, "password")
		}
	}
}

// piped takes X from `echo X | tool` and from `tool <<< X`.
func (sc *scanner) piped(a, b int) {
	s := sc.s
	// Forward: here-strings and here-documents.
	lim := min(len(s), b+400)
	for p := b; p+3 < lim && s[p] != '\n'; p++ {
		if s[p] == '<' && s[p+1] == '<' {
			if s[p+2] == '<' {
				if w, _ := shellWords(s, p+3, nil); len(w) > 0 {
					sc.pipedValue(w[0])
				}
			} else if k := strings.IndexByte(s[p:min(len(s), p+300)], '\n'); k > 0 {
				q := p + k + 1
				e := q + strings.IndexByte(s[q:min(len(s), q+400)]+"\n", '\n')
				if v := s[q:e]; len(v) >= 4 && strings.IndexByte(v, ' ') < 0 {
					sc.pipedValue(shellWord{q, e, v})
				}
			}
			break
		}
	}
	// Backward: over the start of this command to the pipe, then the command before.
	p := a
	for p > 0 && a-p < 300 && s[p-1] != '|' && s[p-1] != '\n' && s[p-1] != ';' && s[p-1] != '&' {
		p--
	}
	if p == 0 || s[p-1] != '|' {
		return
	}
	end := p - 1
	p = end
	for p > 0 && end-p < 600 && s[p-1] != '|' && s[p-1] != '\n' && s[p-1] != ';' && !(s[p-1] == '&' && p > 1 && s[p-2] == '&') {
		p--
	}
	words, _ := shellWords(s[:end], p, nil)
	for len(words) > 0 && !(words[0].val == "echo" || words[0].val == "printf" || words[0].val == "print" || words[0].val == "Write-Output") {
		words = words[1:]
	}
	if len(words) < 2 {
		return
	}
	for i, w := range words[1:] {
		if w.val == "" || w.val[0] == '-' && len(w.val) <= 3 {
			continue
		}
		if words[0].val == "printf" && i == 0 && len(words) > 2 && strings.IndexByte(w.val, '%') >= 0 {
			continue
		}
		sc.pipedValue(w)
	}
}

func (sc *scanner) pipedValue(w shellWord) {
	v := w.val
	for _, t := range [...]string{`\n`, `\r`} {
		v = strings.TrimSuffix(v, t)
	}
	from := 0
	if k := strings.IndexByte(v, ':'); k > 0 && letters(v[:k]) { // chpasswd: user:password
		from = k + 1
	}
	raw := sc.s[w.s:w.e]
	if v != w.val {
		if k := strings.Index(raw, v); k >= 0 && !isRef(v, '\'') && !strings.Contains(v, phOpen) {
			sc.add(w.s+k+from, w.s+k+len(v), "password", len(v)-from >= 6)
		}
		return
	}
	sc.addArg(w, from, clsPassword, "password")
}

// argSecret reports whether a[i] is a secret by its place in an argument list, as in
// ["mysql", "-psecret"] or ["sshpass", "-p", "secret"].
func argSecret(a []any, i int) bool {
	if i > 60 {
		return false
	}
	name, ok := a[0].(string)
	if !ok {
		return false
	}
	name = name[strings.LastIndexByte(name, '/')+1:]
	sc := scanner{}
	var b strings.Builder
	var words []shellWord
	for k := 1; k < len(a) && k <= i; k++ {
		v, ok := a[k].(string)
		if !ok || len(v) > 1024 {
			return false
		}
		words = append(words, shellWord{b.Len(), b.Len() + len(v), v})
		b.WriteString(v)
	}
	sc.s = b.String()
	sc.toolArgs(name, words)
	w := words[len(words)-1]
	for _, x := range sc.spans {
		if x.s <= w.s+3 && x.s >= w.s && x.e == w.e { // the flag of -pSECRET goes too
			return true
		}
	}
	return false
}

// shortFlag reports whether one of the words is a flag such as -nbB that holds c.
func shortFlag(w []shellWord, c byte) bool {
	for _, x := range w {
		if len(x.val) >= 2 && len(x.val) < 6 && x.val[0] == '-' && x.val[1] != '-' && strings.IndexByte(x.val, c) > 0 {
			return true
		}
	}
	return false
}
