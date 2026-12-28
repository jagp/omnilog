package redact

import "strings"

// secretArg tells which argument of a function is a secret: its number from 0, or -1 for
// the last of several. before is the text in front of the name. pair functions take a name
// and a value.
func secretArg(name, before, text string) (at int, pair, ok bool) {
	has := func(l ...string) bool {
		b := before[max(0, len(before)-24):]
		for _, x := range l {
			if strings.Contains(b, x) {
				return true
			}
		}
		return false
	}
	switch name {
	case "password_hash", "password_verify", "crypt", "hashpw", "checkpw", "generatefrompassword", "fernet", "generate_password_hash", "make_password", "scrypt", "scryptsync", "pbkdf2", "pbkdf2sync", "pbekeyspec", "securestring",
		"hashpassword", "comparepassword", "setpassword", "withpassword", "sharedkeycredential", "tochararray", "personalaccesstoken", "scryptpasswordhash", "statictokensource", "applytoken", "with_password", "set_password", "password", "passphrase", "signedstring", "symmetricsecuritykey", "hmacshakeyfor", "secretkeyspec", "symmetrickey", "unlock", "createsecretkey", "hs256", "importkey":
		return 0, false, true
	case "createhmac", "createcipheriv", "createdecipheriv", "createcipher", "createdecipher", "pgp_sym_encrypt", "pgp_sym_decrypt", "aes_encrypt", "aes_decrypt", "hmac_sha256", "hmac_sha1", "hmacsha256", "pbkdf2_hmac", "networkcredential", "pscredential", "usernamepasswordcredentials", "usernamepasswordcredential",
		"usernamepasswordauthenticationtoken", "passwordauthentication", "passwordauthenticator", "basicauth", "setbasicauth", "basic_auth", "httpbasicauth", "httpdigestauth", "httpproxyauth", "http_basic_auth", "basicawscredentials", "userpassword", "setcredentials", "withbasicauth", "simple_bind_s", "simple_bind", "bind_s", "oci_connect",
		"setbasicauthentication", "check_password_hash", "check_password", "verify_password", "checkpassword", "verifypassword", "checkpass", "validatepassword", "compare_password", "bcrypt_check",
		"login_user", "digestauth", "ssh_userauth_password", "auth_password", "userauth_password", "azurenamedkeycredential", "storagesharedkeycredential", "azurekeycredential", "newsharedkeycredential":
		return 1, false, true
	case "hash_hmac", "openssl_encrypt", "openssl_decrypt", "ftp_login", "imap_open", "ldap_bind", "ssh2_auth_password", "getconnection", "mysqli", "mysqli_connect", "mysql_connect", "pdo", "sequelize", "odbc_connect", "plainauth", "addinternetaccount", "crammd5auth", "dbconnect":
		if name == "getconnection" && !has("Manager", "manager") {
			return 0, false, false
		}
		return 2, false, true
	case "mysql_real_connect":
		return 3, false, true
	case "begin":
		return 1, false, has("WiFi", "wifi", "Wifi")
	case "mysqli_real_connect", "real_connect":
		return 2, false, true
	case "newstaticcredentials", "newstaticcredentialsprovider", "newstaticv4", "awscredentials", "sessioncredentials", "basicsessioncredentials":
		return 1, false, true
	case "login", "signin", "sign_in", "log_in", "authenticate", "auth", "signinwithemailandpassword", "loginuser", "ftp", "smtp_auth", "dologin", "loginas", "create_superuser", "create_user", "createsuperuser", "createuserwithemailandpassword", "authorize", "starttlsandlogin":
		return -1, false, true
	case "basic":
		return 1, false, has("redentials", "auth", "Auth")
	case "create", "hash", "hashsync", "compare", "comparesync", "encode", "verify", "matches":
		if name == "encode" && has("jwt", "JWT") || name == "verify" && has("jwt", "JWT", "jsonwebtoken") {
			return 1, false, true
		}
		if name[0] == 'h' && len(name) <= 8 && strings.Contains(text[:min(len(text), 4096)], "bcrypt") || strings.Contains(text[:min(len(text), 4096)], "argon2") && name[0] == 'h' {
			return 0, false, true
		}
		return 0, false, has("crypt", "Password", "argon", "Argon", "passwordEncoder", "hasher")
	case "newinstance":
		return 2, false, has("Sql")
	case "hexdigest", "sha256", "md5", "sha1", "sha512", "sha384":
		if name == "hexdigest" && has("HMAC") {
			return 1, false, true
		}
		return 0, false, true
	case "unlockaccount":
		return 1, false, true
	case "btoa", "b64encode", "base64_encode", "encodetostring", "encode64", "strict_encode64":
		return 0, false, true
	case "signwith":
		return -2, false, true
	case "connect":
		return 2, false, true
	case "credentials":
		return -1, false, true
	case "sign":
		return 1, false, has("jwt", "JWT", "jsonwebtoken", "jose")
	case "decode":
		return 1, false, has("jwt", "JWT")
	case "new":
		return -2, false, has("hmac", "Hmac", "HMAC", "AES", "DES", "Fernet", "Cipher", "cipher")
	case "digest", "base64digest":
		return 1, false, has("HMAC")
	case "hmac":
		return 1, false, true
	case "open":
		return 2, false, has("FTP", "SFTP", "Ftp")
	case "define", "setenv", "putenv", "setproperty", "setitem", "set", "put", "append", "add", "header", "setheader", "setrequestheader", "addheader", "setdefault", "env", "setparameter", "setenvironmentvariable", "set_var", "get", "getenv", "getproperty", "getenvordefault", "env_or", "getordefault", "getstring", "envordefault", "fetch", "config", "stringvar", "string", "envstring", "default", "sys_setenv", "withproperty", "withenv", "addproperty", "field", "setattribute", "insert", "store", "save", "fill", "type", "sendkeys", "setvalue", "putstring", "setoption", "option", "setcookie", "cookie", "buildconfigfield", "resvalue", "stringfield", "property", "param", "queryparam", "addqueryparam", "addparameter", "addwithvalue", "pair", "entry", "of", "with", "arg", "curl_setopt", "setsecret":
		return 0, true, true
	}
	return 0, false, false
}

// call looks at the literals in the arguments that begin at s[i], a parenthesis or the
// space of a Ruby call.
func (sc *scanner) call(i int) {
	s := sc.s
	a := i
	for a > 0 && i-a < 40 && class[s[a-1]]&(cAlnum) != 0 || a > 0 && s[a-1] == '_' && i-a < 40 {
		a--
	}
	if i-a < 2 || i-a >= 40 {
		return
	}
	var buf [40]byte
	name := string(lowerInto(buf[:0], s[a:i]))
	at, pair, ok := secretArg(name, s[max(0, a-24):a], s)
	if !ok {
		return
	}
	if name == "tochararray" { // "x".toCharArray()
		line := s[a-min(a, 200) : a]
		if a > 3 && s[a-1] == '.' && s[a-2] == '"' && (strings.Contains(line, "load(") || strings.Contains(line, "KeySpec") || strings.Contains(line, "assword") || strings.Contains(line, "getKey(")) {
			if q := strings.LastIndexByte(s[max(0, a-120):a-2], '"'); q >= 0 {
				q += max(0, a-120) + 1
				sc.literal(found{s: q, e: a - 2, val: s[q : a-2], q: '"', ok: true}, true)
			}
		}
		return
	}
	if name == "set_password" || name == "setpassword" { // keyring.set_password("service", "bob", "x")
		defer func() {
			if l, n := sc.literals(i + 1); n == 3 && l[2].ok {
				sc.literal(l[2], false)
			}
		}()
	}
	if name == "open" || name == "ftp" { // the host comes first
		at = 2
	}
	lits, argc := sc.literals(i + 1)
	if strings.Contains(name, "64") || name == "btoa" || name == "encodetostring" { // btoa("bob:x")
		v := lits[0]
		if k := strings.IndexByte(v.val, ':'); v.ok && k > 0 && k+4 < len(v.val) && v.val == s[v.s:v.e] && strings.IndexAny(v.val, " /{") < 0 {
			sc.literal(found{s: v.s + k + 1, e: v.e, val: v.val[k+1:], q: v.q, ok: true}, true)
		}
		return
	}
	if pair {
		if name == "stringvar" || name == "string" { // flag.StringVar(&pw, "password", "x", "help")
			for len(lits[0].val) == 0 && lits[1].ok {
				copy(lits[:], lits[1:])
				break
			}
		}
		if lits[0].ok && lits[1].ok {
			n := lits[0].val
			if len(n) <= 100 && strings.IndexByte(n, ' ') < 0 {
				cls := classify(n)
				if v := lits[1]; cls >= clsToken && !hotRef(v.val, n) && acceptLiteral(v.val, name == "define" || name == "putenv" || strings.HasPrefix(name, "set") && name != "set" && cls >= clsSecret) {
					if strings.IndexByte(v.val, ' ') > 0 && strings.HasPrefix(name, "set") && cls >= clsSecret && !trouble(v.val) {
						sc.literal(v, true)
					}
					sc.accept(v, max(cls, clsSecret), ctxData, kindOf(cls, n))
				}
			}
		}
		return
	}
	sure := at >= 0 && !(name == "password" || name == "crypt" || name == "hash" && !strings.Contains(s[:min(len(s), 4096)], "crypt") || name == "sign" || name == "create" || name == "connect" || name == "unlock" || name[0] == 's' && digestName(name) > 0 || name == "md5" || name == "hexdigest")
	if at == -2 {
		for at = 0; at < len(lits)-1 && !lits[at].ok; at++ {
		}
	}
	if name == "connect" && !(lits[0].ok && lits[1].ok && !strings.Contains(lits[1].val, " ")) {
		return
	}
	if at < 0 {
		if argc < 2 {
			if (name == "auth" || name == "authenticate") && lits[0].ok && s[a-1] != ' ' {
				sc.literal(lits[0], false)
			}
			return
		}
		at = argc - 1
		for at > 0 && !lits[at].ok {
			at--
		}
		if at == 0 {
			return
		}
	}
	if at < len(lits) && lits[at].ok {
		sc.literal(lits[at], sure)
	}
}

// hotRef reports whether v only names a secret, as in header("X-Token", "x-token").
func hotRef(v, name string) bool {
	return strings.EqualFold(v, name) || classify(v) != 0 && letters(v)
}

func acceptLiteral(v string, sure bool) bool {
	if len(v) < 4 || len(v) > 512 || isRef(v, '"') || isPath(v) || allSame(v) || ordinal(v) && (len(v) > 14 || classesIn(v)&cDigit != 0) && len(v) > 8 || strings.Contains(v, phOpen) || strings.Contains(v, "://") || strings.IndexAny(v, "<>(){}\n%") >= 0 && letters(strings.Trim(v, "<>(){}\n%")) || classesIn(v)&cAlnum == 0 {
		return false
	}
	if inList(plainWords, lowerOf(v)) || digestName(v) > 0 || strings.HasPrefix(v, "aes-") || strings.HasPrefix(v, "AES") {
		return false
	}
	return sure || !ordinary(v) || loaded(v)
}

// loaded reports whether v is made of an ordinary word and "pass" or "secret", as people
// make passwords: adminpass, password1, testpass123.
func loaded(v string) bool {
	if len(v) > 24 || classesIn(v)&^(cTok|cLower|cDigit|cHex|cIdent) != 0 || strings.IndexAny(v, "_-/") >= 0 {
		return false
	}
	w := strings.TrimRight(v, "0123456789")
	for _, p := range [...]string{"password", "passwd", "pass", "secret", "pw", "pwd"} {
		if w == p {
			return len(v) > len(w)
		}
		if strings.HasSuffix(w, p) {
			return !inList(nonSecretPass, w) && w != "password" && len(w) > len(p)+1
		}
	}
	return false
}

func (sc *scanner) literal(v found, sure bool) {
	if !acceptLiteral(v.val, sure) {
		return
	}
	g := len(v.val) >= 6 && (marked(v.val) || !ordinary(v.val))
	sp := span{s: v.s, e: v.e, kind: "password", global: g}
	if v.val != sc.s[v.s:v.e] {
		sp.val = v.val
	}
	sc.spans = append(sc.spans, sp)
}

// literals returns the string literal in each of the first arguments from p on, looking
// through []byte("x"), Some("x"), new X("x") and the like, and how many arguments there are.
func (sc *scanner) literals(p int) (out [8]found, n int) {
	s := sc.s
	lim := min(len(s), p+800)
	depth := 0
	any := false
	for p < lim && n < len(out) {
		c := s[p]
		switch {
		case isQuote(c) || c == '\\' && p+1 < lim && isQuote(s[p+1]):
			v := sc.extract(p, ctxCode)
			if !v.ok {
				if p+1 < lim && s[p+1] == c { // ""
					p += 2
					any = true
					continue
				}
				return
			}
			if !out[n].ok && depth <= 2 {
				out[n] = v
			}
			any = true
			p = v.e + 1
			if v.e < len(s) && s[v.e] == '\\' {
				p++
			}
			if q := p; q < lim && s[q] == ' ' && q+1 < lim && isQuote(s[q+1]) && depth == 0 { // login "a" "b"
				n++
				p++
			}
			continue
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			if depth == 0 {
				if any {
					n++
				}
				return
			}
			depth--
		case c == ',' && depth == 0:
			n++
		case c == ';' || c == '\n' && !any && n == 0 && p > 0 && s[p-1] != '(':
			if depth == 0 && any {
				n++
			}
			return
		case c == '\n' && depth == 0 && p > 0 && s[p-1] != ',' && s[p-1] != '(' && any:
			n++
			return
		case c > ' ':
			any = true
		}
		p++
	}
	if any && n < len(out) {
		n++
	}
	return
}

// piped takes 'x' of `'x' | password_hash` and `"x" | ConvertTo-SecureString`: b is where
// the filter's name begins.
func (sc *scanner) filtered(b int) {
	s := sc.s
	p := b
	for p > 0 && b-p < 6 && s[p-1] == ' ' {
		p--
	}
	if p == 0 || s[p-1] != '|' {
		return
	}
	for p--; p > 0 && s[p-1] == ' '; p-- {
	}
	if p < 2 || !isQuote(s[p-1]) {
		return
	}
	q := s[p-1]
	if k := strings.LastIndexByte(s[max(0, p-200):p-1], q); k >= 0 {
		k += max(0, p-200) + 1
		sc.literal(found{s: k, e: p - 1, val: s[k : p-1], q: q, ok: true}, true)
	}
}

// dsn takes the password of user:password@tcp(host) which Go's database drivers use.
func (sc *scanner) dsn(i int) {
	s := sc.s
	k := strings.LastIndexByte(s[max(0, i-6):i], '@')
	if k < 0 {
		return
	}
	at := max(0, i-6) + k
	if w := s[at+1 : i]; w != "tcp" && w != "unix" && w != "" && w != "tcp4" {
		return
	}
	a := at
	for a > 0 && at-a < 200 && class[s[a-1]]&cBreak == 0 {
		a--
	}
	if c := strings.IndexByte(s[a:at], ':'); c > 0 {
		v := s[a+c+1 : at]
		if len(v) >= 3 && !isRef(v, 0) && !strings.Contains(v, phOpen) && strings.IndexByte(v, '%') != 0 {
			sc.add(a+c+1, at, "url-password", len(v) >= 6)
		}
	}
}
