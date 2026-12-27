package redact

import "strings"

// How strongly a name says that its value is a secret.
const (
	clsNone     = 0
	clsWeak     = 1 // key, auth, signature: the value must also look random
	clsToken    = 2 // token, which lexers have too: any value that is not a word
	clsSecret   = 3 // api key, secret, auth token
	clsPassword = 4 // password: any value
	clsPin      = 5 // pin, otp: digits
)

// Where a name and value stand.
type context int

const (
	ctxData  context = iota // JSON values, quoted text outside source code
	ctxCode                 // source code
	ctxTight                // name=value in a shell command, env file or URL
	ctxFlag                 // --name value
	ctxLoose                // name: value, name = value in a config file or prose
	ctxProse                // "the password is value"
)

func kindOf(cls int, key string) string {
	if cls >= clsPassword {
		return "password"
	}
	var buf [100]byte
	k := string(lowerInto(buf[:0], key))
	switch {
	case strings.Contains(k, "token") || strings.Contains(k, "bearer") || strings.Contains(k, "jwt"):
		return "token"
	case strings.Contains(k, "cookie") || strings.Contains(k, "sess"):
		return "cookie"
	case strings.Contains(k, "auth"):
		return "auth"
	case strings.Contains(k, "sig"):
		return "signature"
	case strings.Contains(k, "key"):
		return "api-key"
	}
	return "secret"
}

func inList(list, w string) bool {
	if w == "" || len(w) >= 40 {
		return false
	}
	for at := 1; at < len(list); {
		k := strings.Index(list[at:], w)
		if k < 0 {
			return false
		}
		k += at
		at = k + len(w)
		if at < len(list) && list[k-1] == ' ' && list[at] == ' ' {
			return true
		}
	}
	return false
}

// isNeutral reports words that end a name without changing what it names.
func isNeutral(w string) bool {
	switch w {
	case "base", "old", "new", "prod", "production", "dev", "staging", "test", "live", "backup", "primary", "secondary",
		"default", "current", "raw", "plain", "plaintext", "value", "val", "str", "string", "text", "b64", "base64",
		"encoded", "data", "confirm", "confirmation", "again", "repeat", "main", "admin", "user", "root", "db",
		"local", "temp", "tmp", "hash", "hashed", "encrypted":
		return true
	}
	return false
}

// isOther reports words that make a name mean something about the secret rather than the secret.
func isOther(w string) bool {
	switch w {
	case "name", "names", "field", "fields", "type", "types", "url", "uri", "path", "file", "files", "filename",
		"ids", "header", "headers", "label", "labels", "env", "regex", "re", "pattern", "length", "len", "count",
		"size", "expiry", "expires", "expiration", "expired", "exp", "ttl", "policy", "prompt", "error", "errors",
		"err", "message", "msg", "placeholder", "hint", "enabled", "disabled", "required", "format", "ref", "refs",
		"arn", "algorithm", "alg", "method", "mode", "provider", "manager", "service", "store", "reset", "age",
		"max", "min", "limit", "index", "idx", "param", "params", "validator", "valid", "verified", "invalid",
		"handler", "callback", "fn", "func", "function", "class", "group", "kind", "scope", "scopes", "endpoint",
		"host", "port", "username", "state", "status", "strength", "rotation", "version", "bucket", "usage", "stdin",
		"list", "map", "parser", "stream", "pos", "info", "only", "form", "page", "button", "view", "request",
		"response", "link", "position", "offset", "start", "end", "line", "span", "budget", "used", "window", "rate",
		"cost", "tokenizer", "model", "set", "get", "event", "action", "selector", "title", "description", "desc",
		"location", "dir", "folder", "issuer", "audience", "source", "src", "provided", "present", "exists",
		"changed", "updated", "created", "at", "by", "to", "for", "from", "with", "id":
		return true
	}
	return false
}

const nonSecretPass = " bypass compass trespass surpass encompass overpass underpass renderpass onepass multipass subpass singlepass firstpass lastpass keepass minipass askpass "

// classify judges a name such as DB_PASSWORD, clientSecret or --api-key.
func classify(name string) int {
	if len(name) < 2 || len(name) > 100 {
		return 0
	}
	var fb [100]byte
	flat := fb[:0]
	var seg [32]uint8 // start of each word in flat
	ns := 0
	prev := uint16(0)
	for i := 0; i < len(name); i++ {
		c := class[name[i]] & cAlnum
		if c == 0 {
			if name[i] >= 0x80 {
				flat = append(flat, name[i])
			}
			prev = 0
			continue
		}
		if prev == 0 || c == cUpper && prev != cUpper || c == cUpper && i+1 < len(name) && class[name[i+1]]&cLower != 0 && i+2 < len(name) && class[name[i+2]]&cLower != 0 {
			if ns < len(seg) && (ns == 0 || int(seg[ns-1]) != len(flat)) {
				seg[ns] = uint8(len(flat))
				ns++
			}
		}
		b := name[i]
		if c == cUpper {
			b |= 0x20
		}
		flat = append(flat, b)
		prev = c
	}
	f := string(flat)
	for len(f) > 2 && class[f[len(f)-1]]&cDigit != 0 {
		f = f[:len(f)-1]
	}
	last := ""
	for ns > 0 {
		if int(seg[ns-1]) >= len(f) {
			ns--
			continue
		}
		last = f[seg[ns-1]:]
		if ns == 1 || !isNeutral(last) {
			break
		}
		f = f[:seg[ns-1]]
		ns--
	}
	if last == "" {
		return 0
	}
	if ns > 1 && isOther(last) {
		switch {
		case strings.HasSuffix(f, "secretid"):
			return clsSecret
		case strings.HasSuffix(f, "accesskeyid") || strings.HasSuffix(f, "sessionid"):
			return clsWeak
		}
		return 0
	}
	has := func(w string) bool { return strings.Contains(f, w) }
	ends := func(w string) bool { return strings.HasSuffix(f, w) }
	switch last {
	case "pass", "pw", "psw", "pswd", "pwd", "mdp", "pword", "passw", "senha", "parola", "passwords", "passwds", "passe", "psk":
		return clsPassword
	case "pin", "otp", "cvv", "cvc", "totp", "mfa":
		return clsPin
	case "token":
		if name[0]|0x20 == 'x' && name[1] == '-' { // an HTTP header
			return clsSecret
		}
		if f == "token" || !has("api") && !has("auth") && !has("access") && !has("secret") && !has("bot") && !has("session") && !has("refresh") && !has("bearer") {
			return clsToken
		}
		return clsSecret
	case "pat", "jwt", "cred", "creds", "pepper", "clave", "bearer", "secret", "credential", "credentials", "mnemonic", "community", "kek":
		return clsSecret
	}
	if has("public") && !has("pass") {
		return 0
	}
	if has("password") || has("passwd") || has("passphrase") || has("passcode") || has("passwort") || has("kennwort") ||
		has("contrase") || has("wachtwoord") || has("motdepasse") || has("passwrd") || has("masterauth") {
		if ends("less") {
			return 0
		}
		return clsPassword
	}
	if ends("pwd") || len(last) >= 4 && (ends("pw") || ends("psk")) || ends("pass") && !inList(nonSecretPass, last) {
		return clsPassword
	}
	if ends("secret") || ends("secretkey") || ends("token") || ends("apikey") || ends("seedphrase") || ends("seedwords") || ends("credentials") ||
		has("privatekey") || has("recoverycode") || has("backupcode") || has("recoveryphrase") || has("recoverykey") {
		return clsSecret
	}
	if last == "key" || strings.HasSuffix(last, "key") {
		for _, k := range [...]string{"access", "signing", "encryption", "encrypt", "master", "auth", "license", "licence", "account", "shared", "app", "application",
			"service", "deploy", "client", "enc", "ssh", "product", "activation", "unseal", "crypt", "crypto", "cipher", "hmac", "aes", "secure", "security", "storage", "subscription", "admin", "write", "ingest", "integration", "webhook", "token", "jwt", "cookie", "session", "bot"} {
			if strings.HasSuffix(f, k+"key") {
				return clsSecret
			}
		}
		if ends("cachekey") || ends("primarykey") || ends("foreignkey") || ends("partitionkey") || ends("sortkey") || ends("hotkey") || ends("monkey") {
			return 0
		}
		return clsWeak
	}
	if last == "auth" && (ns > 1 || name[0] == '_') {
		return clsToken
	}
	switch last {
	case "keys", "auth", "authorization", "session", "sessionid", "sess", "sid", "sessid", "phpsessid", "jsessionid", "code", "nonce", "salt", "seed", "cookie", "cookies", "webhook", "license",
		"licence", "tokens", "secrets", "authtok", "cert", "dsn", "basic", "authentication", "tok", "hash", "phrase", "csrf", "xsrf", "secretaccess":
		return clsWeak
	}
	if ends("sessionid") || ends("sessid") {
		return clsWeak
	}
	return 0
}

// Words that a value of a password or token field may be without being one: types,
// states, other field names, first words of prose.
const plainWords = " true false null nil none undefined str string int integer int8 int16 int32 int64 uint uint8 uint16 uint32 uint64 float32 float64 usize bool boolean bytes byte any object optional required char text number float void self this type value name " +
	"password passwd pass pwd passphrase passcode token tokens secret secrets key keys apikey api_key api-key auth bearer basic digest oauth oauth2 cookie header headers query body hidden email username user users login " +
	"json yaml form file path env environment input output prompt stdin default empty missing invalid valid expired revoked unknown error failed failure denied wrong incorrect correct changed updated removed added deleted reset rotated stored hashed encrypted " +
	"the a an is are was be been in on of to for from with and or not no yes if it its your my our their his her this that these those must should can cannot may will would has have had when where which who what why how all each every some only same new old more than then also " +
	"example sample placeholder redacted masked removed omitted changeit here there below above see using use used via as at by " +
	"let var const func function return class def import async await new typeof static public private protected export declare readonly final len " +
	"utf8 utf-8 sha1 sha256 sha512 base64 md5 hs256 rs256 bcrypt argon2 pbkdf2 scrypt x509 http https localhost oauth1 plaintext plain-text access_token refresh_token id_token csrf jwt " +
	"stored-in-vault managed read write admin-only disabled enabled off on "

// commonWord is for values that are never worth replacing where nothing marks them.
func commonWord(v string) bool {
	if len(v) > 24 {
		return false
	}
	var b [24]byte
	l := string(lowerInto(b[:0], v))
	return inList(plainWords, l) || inList(" postgres postgresql mysql mongodb mariadb redis rabbitmq guest admin administrator root test testing tester demo changeme change-me letmein development production staging debug info warning master develop main server client service system operator docker kubernetes ubuntu debian windows github gitlab google amazon azure "+
		"function object result response request message content 123456 1234567 12345678 000000 111111 ", l)
}

// distinctive reports whether v may be replaced wherever it appears.
func distinctive(v string) bool {
	if len(v) < 6 || len(v) > 1<<17 || commonWord(v) || allSame(v) || strings.Contains(v, phOpen) || strings.TrimSpace(v) == "" {
		return false
	}
	return !isPath(v) && class[v[0]] != cBreak || len(v) >= 24
}

// plainValue is the test for environment values with a name that says nothing.
func plainValue(v string) bool {
	if len(v) < 8 || commonWord(v) || allSame(v) || isPath(v) || isRef(v, 0) || strings.IndexByte(v, ' ') >= 0 || strings.Contains(v, "://") || isUUID(v) || strings.IndexByte(v, ':') >= 0 {
		return true
	}
	if strongPassword(v) {
		return false
	}
	if hexOnly(v) {
		c := classesIn(v)
		return len(v) < 20 || c&cDigit == 0 || c&(cUpper|cLower) == 0 || len(v) == 40
	}
	return len(v) < 16 || strings.IndexByte(v, '/') >= 0 || score(v) < 90
}

func isPath(v string) bool {
	if v == "" {
		return false
	}
	if v[0] == '/' && len(v) > 1 || strings.HasPrefix(v, "./") || strings.HasPrefix(v, "../") || strings.HasPrefix(v, "~/") || strings.HasPrefix(v, "file:") ||
		len(v) > 3 && v[1] == ':' && (v[2] == '\\' || v[2] == '/') && isAlnum(v[0]) {
		return score(v) < 100
	}
	if k := strings.LastIndexByte(v, '.'); k > 0 && len(v)-k <= 5 && len(v)-k >= 3 {
		switch v[k+1:] {
		case "pem", "key", "txt", "json", "yaml", "yml", "env", "crt", "cer", "p12", "pfx", "jks", "conf", "cfg", "ini", "js", "ts", "py", "go", "sh", "md", "html", "toml", "xml", "log", "pub":
			return score(v) < 100
		}
	}
	return false
}

// isRef reports whether v points to a secret or stands for one instead of being one.
func isRef(v string, q byte) bool {
	if v == "" {
		return true
	}
	switch v[0] {
	case '`':
		return true
	case '$':
		if len(v) == 1 {
			return true
		}
		if v[1] == '{' || v[1] == '(' {
			return true
		}
		k := 1
		for k < len(v) && (isAlnum(v[k]) || v[k] == '_' || v[k] == ':' || v[k] == '.' || v[k] == '-' && q == 0) {
			k++
		}
		if k == len(v) || v[k] == '[' {
			return q != '\'' || classesIn(v)&cLower == 0 || classesIn(v)&cDigit == 0
		}
		return class[v[k]]&cBreak != 0 || strings.IndexByte(v, '/') > 0
	case '<':
		return strings.IndexByte(v, '>') > 0 || q == 0
	case '{':
		return strings.HasPrefix(v, "{{") || strings.HasPrefix(v, "{%") || v == "{}" || v[len(v)-1] == '}'
	case '[':
		return strings.HasPrefix(v, phOpen) || v[len(v)-1] == ']' || letters(v[1:])
	case '%':
		return len(v) < 4 || v[len(v)-1] == '%' || v[1] == '(' || v[1] == '{'
	case '@':
		return q == 0 && len(v) > 1 && (v[1] == '.' || v[1] == '/' || isPath(v[1:]) || v[1] == '-')
	case '!':
		return q == 0 && (strings.HasPrefix(v, "!Ref") || strings.HasPrefix(v, "!Sub") || strings.HasPrefix(v, "!Get") || strings.HasPrefix(v, "!vault") || strings.HasPrefix(v, "!reference") || strings.HasPrefix(v, "!!"))
	case '#':
		return strings.HasPrefix(v, "#{")
	}
	if strings.HasPrefix(v, "--") && letters(v) || strings.HasPrefix(v, "\\$") {
		return true
	}
	if len(v) > 2 && allSame(v) && class[v[0]]&cDigit == 0 && v[0] != 'a' {
		return true
	}
	if strings.Contains(v, "${") || strings.Contains(v, "{{") || strings.Contains(v, "$(") || strings.HasPrefix(v, "...") || strings.HasPrefix(v, "***") || strings.HasPrefix(v, "xxx") || strings.HasPrefix(v, "XXX") || strings.HasPrefix(v, "•") || strings.HasPrefix(v, "…") {
		return true
	}
	var b [16]byte
	l := string(lowerInto(b[:0], v[:min(len(v), 16)]))
	for _, p := range [...]string{"your-", "your_", "your ", "yourp", "yours", "yourt", "youra", "replace", "insert-", "insert_", "op://", "vault:", "arn:aws:", "env:", "env.", "process.env", "os.environ", "secrets.", "secretref", "ref+", "keyring:", "ssm:", "sm://", "gcp:", "awssm", "akv:"} {
		if strings.HasPrefix(l, p) {
			return true
		}
	}
	return false
}

// passwordLike reports whether v cannot be an ordinary word.
func passwordLike(v string) bool {
	c := uint16(0)
	sym := false
	for i := 0; i < len(v); i++ {
		c |= class[v[i]]
		if class[v[i]]&cSym != 0 && i > 0 || v[i] == '+' || v[i] == '~' || v[i] == '=' {
			sym = true
		}
	}
	return len(v) >= 5 && (c&cDigit != 0 && (c&(cUpper|cLower) != 0 || len(v) >= 6) || sym || score(v) > 48)
}

// letters reports whether v is made of words only: letters and joining punctuation.
func letters(v string) bool {
	for i := 0; i < len(v); i++ {
		if class[v[i]]&(cUpper|cLower) == 0 && v[i] != '_' && v[i] != '-' && v[i] != '.' && v[i] != ' ' {
			return false
		}
	}
	return true
}

// acceptValue decides whether v, the value of a name of class cls, is a secret, and
// whether it is distinctive enough to replace everywhere.
func acceptValue(cls int, v string, q byte, ctx context) (global, ok bool) {
	n := len(v)
	if n < 4 || n > 8192 || isRef(v, q) || publicID(v) || strings.Contains(v, phOpen) {
		return false, false
	}
	c := classesIn(v)
	digits := c&(cUpper|cLower) == 0 && c&cDigit != 0
	switch cls {
	case clsNone:
		return false, false
	case clsWeak:
		if strings.IndexByte(v, ' ') >= 0 || strings.Contains(v, "://") || isUUID(v) || isPath(v) {
			return false, false
		}
		if len(v) > 1024 {
			return false, false // left to blob
		}
		if ctx == ctxCode && q == 0 {
			return true, bareRandom(v)
		}
		if weakRandom(v) && !(strings.IndexByte(v, '/') >= 0 && score(v) < 90) {
			return true, true
		}
		return true, strongPassword(v) || ctx == ctxFlag && n >= 8 && c&(cUpper|cLower) == cUpper|cLower && c&cDigit != 0 && strings.IndexAny(v, "./:@,") < 0
	case clsPin:
		if digits && n <= 10 && (ctx != ctxCode || q != 0) {
			return n >= 6, true
		}
		return true, n >= 10 && ctx != ctxProse && classesIn(v)&cDigit != 0 && strings.IndexAny(v, "|._ -") < 0 && weakRandom(v)
	}
	if allSame(v) && !digits {
		return false, false
	}
	if digits {
		for i := 0; i < n; i++ { // 2024-01-02, 1.2.3, 12:30
			if class[v[i]]&cDigit == 0 && v[i] != '-' {
				return false, false
			}
		}
		if (cls == clsToken || cls == clsSecret) && n < 8 || ctx == ctxCode && q == 0 && n < 6 {
			return false, false
		}
		return n >= 8, true
	}
	if isPath(v) {
		return false, false
	}
	if k := strings.Index(v, "://"); k > 0 && k < 12 {
		return false, false // the URL rules decide
	}
	if cls != clsPassword && strings.IndexByte(v, '/') > 0 && c&cDigit == 0 && score(v) < 60 || strings.HasSuffix(v, "/tcp") || strings.HasSuffix(v, "/udp") ||
		q == 0 && ctx == ctxLoose && c&cDigit == 0 && strings.IndexByte(v, '.') > 0 && codeish(v) {
		return false, false // prod/db/password, 464/tcp, var.db_password
	}
	if commonWord(v) {
		// admin, changeme and the like are real passwords, but only next to the word.
		var b [24]byte
		if inList(plainWords, string(lowerInto(b[:0], v))) || cls != clsPassword || ctx == ctxCode && q == 0 || ctx == ctxProse && q == 0 {
			return false, false
		}
		return false, true
	}
	if strings.IndexByte(v, ' ') >= 0 || strings.IndexByte(v, '\n') >= 0 {
		return true, phrase(cls, v, ctx)
	}
	if letters(v) && score(v) < 60 {
		if ctx == ctxCode {
			if q == 0 || cls < clsSecret || cls == clsSecret && n < 8 {
				return false, false
			}
			return false, v[0]&0x20 != 0 && strings.IndexAny(v, "._- ") < 0
		}
		if cls == clsPassword {
			return n >= 6, ctx != ctxProse || q != 0
		}
		// Token fields often hold names: `token: github-app`.
		if n >= 6 && strings.IndexAny(v, "._- ") < 0 && ctx != ctxProse && (q != 0 || cls == clsSecret) {
			return n >= 8, true
		}
		return n >= 8, (ctx == ctxTight || ctx == ctxFlag) && n >= 6 && !strings.HasSuffix(v, "_KEY") && !strings.HasSuffix(v, "_TOKEN")
	}
	if q == 0 && codeish(v) {
		return false, false
	}
	if ctx == ctxCode {
		if q == 0 {
			// x1, token2, buf[3]: names, unless random.
			return true, bareRandom(v)
		}
		if strings.Contains(v, "%s") || strings.Contains(v, "%v") || strings.Contains(v, "%d") || strings.Contains(v, "{}") || strings.IndexAny(v, "<>\\()[]{}|") >= 0 && !passwordLike(v) {
			return false, false
		}
		if (cls == clsToken || cls == clsSecret) && n < 8 {
			return false, passwordLike(v) && c&cDigit != 0 && c&(cUpper|cLower) != 0
		}
		if classesIn(v)&cAlnum == 0 {
			return false, false
		}
	}
	if classesIn(v)&cAlnum == 0 && n < 6 {
		return false, false
	}
	if (cls == clsToken || cls == clsSecret) && q == 0 && ctx == ctxLoose && !passwordLike(v) {
		return false, false
	}
	return true, true
}

// bareRandom is weakRandom for a word of source code that is not in quotes.
func bareRandom(v string) bool {
	for i := 0; i < len(v); i++ {
		if class[v[i]]&cTok == 0 && v[i] != '=' {
			return false
		}
	}
	return classesIn(v)&cDigit != 0 && len(v) >= 12 && weakRandom(v) && score(v) > 60 && !(v[0] == '0' && v[1]|0x20 == 'x' && len(v) < 34)
}

// marked reports whether a value found in loose context is unlike the names and words of
// ordinary text, so that replacing it elsewhere is safe.
func marked(v string) bool {
	c := classesIn(v)
	if codeish(v) || c&cAlnum == 0 {
		return false
	}
	sym := false
	for i := 0; i < len(v); i++ {
		sym = sym || class[v[i]]&cSym != 0
	}
	return score(v) > 60 || c&cDigit != 0 && (sym || c&(cUpper|cLower) == cUpper|cLower || len(v) >= 7 && !strings.HasSuffix(v, "32") && !strings.HasSuffix(v, "64")) || sym && len(v) >= 8 && strings.IndexAny(v, "()=<>&%$") < 0
}

// codeish reports whether an unquoted value is an expression: a call, a member, an index.
func codeish(v string) bool {
	k := 0
	if v[0] == '&' || v[0] == '*' || v[0] == '!' || v[0] == '(' || v[0] == '-' {
		k = 1
	}
	if k >= len(v) || class[v[k]]&(cUpper|cLower) == 0 && v[k] != '_' {
		return false
	}
	a := k
	parts, digit := 0, false
	for k < len(v) {
		c := v[k]
		switch {
		case class[c]&cDigit != 0:
			digit = true
		case class[c]&(cUpper|cLower) != 0 || c == '_':
		case c == '.' || c == ':' && k+1 < len(v) && (v[k+1] == ':' || v[k-1] == ':') || c == '?' || c == '-' && k+1 < len(v) && v[k+1] == '>':
			parts++
		case c == '(' || c == '[' || c == '{':
			return k > a && (!digit || strings.IndexAny(v[k:], ")]}") > 0 || k == len(v)-1)
		case c == ',' || c == ';' || c == ')':
			return parts > 0 || !digit && k == len(v)-1
		default:
			return false
		}
		k++
	}
	return parts > 0 && (score(v) < 60 || !digit && parts*8 >= len(v)-24) && !(digit && passwordLike(v) && parts == 1 && v[len(v)-1] != '.' && len(v) < 12 && class[v[0]]&cUpper == 0)
}

// phrase judges a value of several words.
func phrase(cls int, v string, ctx context) bool {
	if ctx == ctxCode && cls != clsPassword {
		return false
	}
	words, odd, stops, soft, lower, punct := 0, 0, 0, 0, 0, 0
	for p := 0; p < len(v); {
		for p < len(v) && v[p] <= ' ' {
			p++
		}
		q := p
		for q < len(v) && v[q] > ' ' {
			q++
		}
		if q == p {
			break
		}
		w := v[p:q]
		p = q
		words++
		t := strings.TrimRight(w, ".,:;?)")
		if t != w {
			punct++
		}
		if len(t) < 20 {
			var b [20]byte
			l := string(lowerInto(b[:0], t))
			if inList(" the a an is are was be must should your my to for of in on this that these not no use used if it can will with and or by as when after before do does has have you we ", l) {
				stops++
				continue
			}
			if inList(plainWords, l) {
				soft++
			}
		}
		if class[w[0]]&cLower != 0 {
			lower++
		}
		if passwordLike(t) && strings.IndexAny(t, "(){}<>\"'`/") < 0 {
			odd++
		}
	}
	if words < 4 {
		stops += soft
	}
	if ctx == ctxCode {
		return stops == 0 && punct == 0 && (odd > 0 && words <= 4 || lower == words && words >= 4 && words <= 24)
	}
	if odd > 0 && words <= 6 && stops <= 1 {
		return true
	}
	if ctx == ctxLoose && cls != clsPassword && class[v[0]]&cUpper != 0 {
		return false // secret:   Manage GitHub secrets
	}
	return stops == 0 && punct == 0 && words >= 2 && words <= 24 && (lower == words || words <= 4 && ctx != ctxLoose && ctx != ctxProse)
}

// isCode tells source code from commands, configuration and prose.
func (sc *scanner) isCode() bool {
	if sc.code == 0 {
		sc.code = -1
		s := sc.s
		if len(s) > 1<<14 {
			s = s[:1<<14]
		}
		if len(s) > 60 {
			n := 0
			for i, w := range [...]string{"func ", "def ", "#include", ");\n", " => ", "self.", "struct", "void ", "const ", "elif ", " fn ", "();", "()\n", " := ", // telling
				"import ", "return ", "class ", "function", "package ", "public ", "var ", "let ", "else {", "null"} {
				if strings.Contains(s, w) {
					if n++; i < 14 {
						n++
					}
					if n >= 4 {
						sc.code = 1
						break
					}
				}
			}
		}
	}
	return sc.code > 0
}

// word is called when one of the triggers ends at or near s[i:].
func (sc *scanner) word(i int) {
	s := sc.s
	if i < sc.keyDone {
		return
	}
	a, b := i, i
	for a > 0 && i-a < 64 && class[s[a-1]]&cIdent != 0 {
		a--
	}
	for b < len(s) && b-i < 100 && class[s[b]]&cIdent != 0 {
		b++
	}
	sc.keyDone = b
	if a+8 == b && s[a:b] == "chpasswd" && (b == len(s) || s[b] != ' ') {
		sc.command(a, b)
	}
	if b >= len(s) {
		if a > 0 && s[a-1] == ' ' && a < b {
			sc.proseBefore(a, classify(s[a:b]), "password")
		}
		return
	}
	dashes := 0
	for a < b && s[a] == '-' {
		a++
		dashes++
	}
	if b-a < 2 {
		return
	}
	next := s[b]
	if next == ' ' && dashes == 0 && (b >= sc.cmdDone || s[a] == 's') && class[s[a]]&(cLower|cDigit) != 0 && b-a <= 16 {
		sc.command(a, b)
	}
	// Leave quickly unless something that can be a value follows.
	switch next {
	case '<':
		if !after(s, b, "</") && !after(s, b, "<<") {
			return
		}
	case '.', ')':
		if next == '.' && after(s, b, ".*") && b+2 < len(s) { // a search pattern: password.*x
			if cls := classify(s[a:b]); cls >= clsToken {
				sc.value(b+2, cls, s[a:b], ctxTight, kindOf(cls, s[a:b]))
			}
			return
		}
		if next == ')' && b-a <= 20 {
			sc.sqlValues(a, b, classify(s[a:b]))
		}
		if a > 0 && s[a-1] == ' ' {
			sc.proseBefore(a, classify(s[a:b]), "password")
		}
		return
	case '=', ':', '"', '\'', '\\', ']', '>', '|', '`', '*', ',', '(', 0xc3, '\n', '\r', '%', ';', '\t', '}', '!':
	case ' ':
	default:
		return
	}
	for b > a && (s[b-1] == '-' || s[b-1] == '_') {
		b--
	}
	name := s[a:b]
	if next == 0xc3 && strings.HasSuffix(strings.ToLower(name), "contrase") {
		for b < len(s) && (s[b] >= 0x80 || isAlnum(s[b])) {
			b++
		}
		if b >= len(s) {
			return
		}
	}
	cls := classify(name)
	if cls == clsNone && next == '=' && a > 0 && (s[a-1] == '&' || s[a-1] == '?') && (strings.EqualFold(name, "sig") || strings.HasSuffix(name, "ignature")) {
		cls = clsWeak
	}
	if next == '(' || next == '=' && b+1 < len(s) && s[b+1] == '(' {
		sc.credentialCall(name, b)
	}
	if cls == clsNone {
		sc.special(a, b, name)
		return
	}
	if a > 3 && s[a-1] == ' ' {
		if cls == clsWeak && len(name) <= 4 && name[0]|0x20 == 'k' && secretKeyWord(s[max(0, a-14):a-1]) {
			cls, name = clsSecret, "api key"
		}
		if next == ' ' || next == '\n' || next == ',' {
			sc.proseBefore(a, cls, kindOf(cls, name))
		}
	}
	if (name == "PWD" || name == "OLDPWD") && (a == 0 || s[a-1] != ';') && (next != '=' || b+2 >= len(s) || strings.IndexByte("/$.~\"'`{", s[b+1]) >= 0 || s[b+2] == ':') {
		return // the working directory, but for ODBC strings
	}
	if name == "PASS" && next == ':' && b+1 < len(s) && s[b+1] == ' ' {
		return // test output
	}
	if dashes > 0 && (dashes <= 2) && (a-dashes == 0 || !isAlnum(s[a-dashes-1])) && (next == ' ' || next == '=') {
		sc.flag(a, b, cls, name)
		return
	}
	if len(name) >= 4 && (name[0]|0x20) == 'b' && (strings.EqualFold(name, "bearer") || strings.EqualFold(name, "basic")) {
		if sc.scheme(a, b, name) {
			return
		}
	}
	sc.key(a, b, cls, name)
}

// secretKeyWord reports whether before ends in a word that makes "key" a secret one.
func secretKeyWord(before string) bool {
	w := before[strings.LastIndexAny(before, " \n\t\"'(*")+1:]
	return len(w) >= 3 && inList(" leaked hardcoded shared pre-shared radius-server api access secret private signing encryption license licence auth ssh master service account deploy admin app application ", string(lowerInto(nil, w)))
}

// special handles words that are not names of secrets themselves.
func (sc *scanner) special(a, b int, name string) {
	s := sc.s
	switch name {
	case "identified", "IDENTIFIED": // SQL: IDENTIFIED BY 'x', IDENTIFIED WITH plugin AS 'x'
		if !after(s, b, " BY ") && !after(s, b, " by ") && !after(s, b, " WITH ") && !after(s, b, " with ") {
			return
		}
		k := strings.IndexByte(s[b:min(len(s), b+80)], '\'')
		if k > 0 && strings.IndexByte(s[b:b+k], ';') < 0 {
			sc.value(b+k, clsPassword, name, ctxData, "password")
		}
	case "SecureString", "ConvertTo-SecureString", "securestring", "convertto-securestring": // PowerShell
		if k := strings.IndexAny(s[b:min(len(s), b+40)], "'\"\n|;)"); k > 0 && isQuote(s[b+k]) {
			sc.value(b+k, clsPassword, name, ctxData, "password")
		}
	case "send": // expect scripts: send "x\r"
		if b+3 < len(s) && s[b+1] == '"' && strings.Contains(s[max(0, b-300):b], "assword") {
			if v := sc.extract(b+1, ctxData); v.ok {
				t := strings.TrimSuffix(strings.TrimSuffix(v.val, `\n`), `\r`)
				if _, ok := acceptValue(clsPassword, t, '"', ctxData); ok {
					sc.add(v.s, v.s+len(t), "password", true)
				}
			}
		}
	}
}

// scheme handles "Bearer x" and "Basic x" wherever they are.
func (sc *scanner) scheme(a, b int, name string) bool {
	s := sc.s
	p := b
	for p < len(s) && p-b < 4 && (s[p] == ' ' || s[p] == ':' || s[p] == '=') {
		p++
	}
	if p == b || p >= len(s) {
		return false
	}
	q := p
	for q < len(s) && q-p < 8192 && class[s[q]]&cBreak == 0 && strings.IndexByte("<>(){}[],;\\", s[q]) < 0 {
		q++
	}
	v := strings.TrimRight(s[p:q], ".:")
	if len(v) < 6 || isRef(v, 0) {
		return false
	}
	if name[1]|0x20 == 'a' { // basic
		d := decode64(v)
		k := strings.IndexByte(string(d), ':')
		if k < 0 || !printable(d) {
			return false
		}
		sp := span{s: p, e: p + len(v), kind: "basic-auth", global: true}
		if _, ok := acceptValue(clsPassword, string(d[k+1:]), '"', ctxData); ok {
			sp.more = []string{string(d[k+1:])}
		}
		sc.spans = append(sc.spans, sp)
		sc.keyDone = p + len(v)
		return true
	}
	if letters(v) && score(v) < 60 || isPath(v) || !passwordLike(v) && len(v) < 16 || codeish(v) && score(v) < 90 {
		return false
	}
	sc.add(p, p+len(v), "token", true)
	sc.keyDone = p + len(v)
	return true
}

// flag handles --name value and --name=value.
func (sc *scanner) flag(a, b, cls int, name string) {
	s := sc.s
	p := b
	if s[p] == '=' {
		p++
	} else {
		for p < len(s) && p-b < 8 && (s[p] == ' ' || s[p] == '\t') {
			p++
		}
		if strings.HasPrefix(s[p:], "\\\n") {
			p += 2
			for p < len(s) && s[p] == ' ' && p-b < 40 {
				p++
			}
		}
		if p < len(s) && s[p] == '-' && !(p+1 < len(s) && isAlnum(s[p+1]) && cls == clsPassword) {
			return
		}
	}
	if p >= len(s) || s[p] == '\n' {
		return
	}
	sc.value(p, cls, name, ctxFlag, kindOf(cls, name))
}

// key looks for the value that belongs to the name s[a:b].
func (sc *scanner) key(a, b, cls int, name string) {
	s := sc.s
	n := len(s)
	kind := kindOf(cls, name)
	var before byte
	if a > 0 {
		before = s[a-1]
	}
	if before == '$' { // PHP and PowerShell assign to $password; elsewhere it is a reference
		k := b
		for k < n && s[k] == ' ' {
			k++
		}
		if k+1 < n && (s[k] == '=' && s[k+1] != '=' || after(s, k, "==") && k+3 < n && (isQuote(s[k+3]) || isQuote(s[k+2]))) {
			before = ' '
		}
	}
	if before == '$' || before == '{' && a > 1 && s[a-2] == '$' || before == '%' {
		// ${PASSWORD:-default}
		if before == '{' && b+2 < n && s[b] == ':' && (s[b+1] == '-' || s[b+1] == '=') {
			e := strings.IndexByte(s[b+2:min(n, b+300)], '}')
			if e > 0 {
				v := strings.Trim(s[b+2:b+2+e], `"'`)
				if g, ok := acceptValue(cls, v, '"', ctxTight); ok {
					p := b + 2 + strings.Index(s[b+2:b+2+e], v)
					sc.add(p, p+len(v), kind, g)
				}
			}
		}
		return
	}
	p := b
	quoted := false
	for p < n && p-b < 8 {
		if c := s[p]; isQuote(c) && p-b < 6 {
			quoted = true
		} else if c != '\\' && c != ']' && c != '*' && !(c == '}' && before == '{') {
			break
		}
		p++
	}
	if quoted && (before == 0 || !isQuote(before)) && s[b] != ']' && before != '[' && !nameInQuotes(s, a) {
		// password "x", password 'x' without a space do not occur; a quote right after
		// the name closes a string that ends in it.
		quoted = false
	}
	q := p
	for q < n && q-p < 64 && (s[q] == ' ' || s[q] == '\t') {
		q++
	}
	if q >= n {
		return
	}
	spaced := q > p
	ctx := ctxLoose
	switch c := s[q]; c {
	case '=':
		q++
		switch {
		case q < n && s[q] == '>':
			q++
		case q < n && s[q] == '=':
			for q < n && s[q] == '=' {
				q++
			}
			ctx = ctxCode
		case q < n && s[q] == '~':
			return
		case !spaced && q < n && s[q] != ' ':
			ctx = ctxTight
		}
	case ':':
		q++
		if q < n && s[q] == ':' {
			if q+1 < n && s[q+1] == ' ' || before == '\'' {
				q++
			} else {
				return
			}
		} else if q < n && s[q] == '=' {
			q++
			ctx = ctxCode
		} else if e := typeEnd(s, q); e > 0 {
			q = e
			ctx = ctxCode
		} else if q < n && (s[q] == '-' || s[q] == '/' && q+1 < n && s[q+1] == '/') {
			return
		}
	case '!':
		if q+1 >= n || s[q+1] != '=' {
			return
		}
		q += 2
		for q < n && s[q] == '=' {
			q++
		}
		ctx = ctxCode
	case '<':
		if q+1 < n && s[q+1] == '-' {
			q += 2
		} else if after(s, q, "<<") {
			break // NAME<<EOF, below
		} else if after(s, q, "</") { // <name>db.password</name><value>x</value>
			sc.sibling(a, q, cls, kind)
			return
		} else {
			return
		}
	case '>':
		sc.element(a, q, cls, kind, before)
		sc.sibling(a, q, cls, kind)
		return
	case '|':
		if !spaced || cls == clsWeak {
			return
		}
		sc.cell(q+1, cls, kind)
		sc.table(a, b, cls, kind)
		return
	case ',', ';', '\n', '\r', '\t':
		if c == ',' && !quoted && !spaced {
			sc.sqlValues(a, b, cls)
		}
		if quoted && c == ',' && (before == '-' || callBefore(s, a)) {
			q++
			for q < n && s[q] == ' ' {
				q++
			}
			if q < n && isQuote(s[q]) {
				v := sc.extract(q, ctxCode)
				if before == '-' && v.ok && s[q+1] != '-' {
					sc.accept(v, cls, ctxFlag, kind)
				} else if v.ok && passwordLike(v.val) && classesIn(v.val)&cDigit != 0 {
					sc.accept(v, cls, ctxCode, kind)
				}
			}
			return
		}
		sc.table(a, b, cls, kind)
		sc.sibling(a, q, cls, kind)
		if c == '\n' && before == '\n' && cls >= clsToken && q+1 < n {
			sc.nextLine(q+1, cls, kind)
		}
		return
	case '-', 0xe2: // password - x, password -> x, password → x
		if !spaced || cls < clsToken {
			return
		}
		for _, w := range [...]string{"- ", "-> ", "--> ", "→ ", "– ", "— ", "=> ", "│ "} {
			if after(s, q, w) {
				sc.loose(q+len(w), cls, kind)
				return
			}
		}
		return
	case '(':
		if spaced && cls >= clsToken && !sc.isCode() {
			sc.loose(q+1, cls, kind)
			return
		}
		if q+1 < n && isQuote(s[q+1]) && cls >= clsToken {
			v := sc.extract(q+1, ctxCode)
			if v.ok && !(v.e+2 < n && s[v.e+1] == ',') && strings.IndexByte(v.val, ' ') < 0 && (passwordLike(v.val) || cls == clsPassword) && !strings.HasSuffix(v.val, ":") {
				sc.accept(v, cls, ctxCode, kind)
			}
		}
		return
	default:
		if quoted {
			sc.sibling(a, q, cls, kind)
			if before != '`' {
				return
			}
		}
		if cls >= clsToken && spaced {
			sc.prose(a, q, cls, kind, name)
		}
		return
	}
	// Skip to the value.
	r := q
	for r < n && r-q < 64 && (s[r] == ' ' || s[r] == '\t' || s[r] == '*' && before == '*') {
		r++
	}
	if r >= n {
		return
	}
	if r > q && ctx == ctxTight {
		ctx = ctxLoose
	}
	if after(s, r, "string(") { // PHP var_dump: string(7) "x"
		if k := strings.Index(s[r:min(n, r+16)], ") \""); k > 0 {
			r += k + 2
		}
	}
	if !quoted && isQuote(s[r]) && s[r-1] == '=' && openQuote(s, a) == s[r] {
		return // "password=" + x: the quote closes the string that the name is in
	}
	if s[r] == '\n' || s[r] == '\r' {
		if s[r] == '\r' {
			r++
		}
		if cls >= clsToken && r+1 < n {
			sc.nextLine(r+1, cls, kind)
		}
		return
	}
	if (s[r] == '|' || s[r] == '>') && r+1 < n && strings.IndexByte("\n\r-+ ", s[r+1]) >= 0 {
		if k := strings.IndexByte(s[r:min(n, r+20)], '\n'); k > 0 && cls >= clsToken {
			sc.block(r+k+1, a, cls, kind)
		}
		return
	}
	if s[r] == '[' && !strings.HasPrefix(s[r:], phOpen) {
		sc.list(r+1, cls, kind)
		return
	}
	if strings.HasPrefix(s[r:], "<<") { // NAME<<EOF
		if k := strings.IndexByte(s[r:min(n, r+40)], '\n'); k > 0 {
			sc.nextLine(r+k+1, cls, kind)
		}
		return
	}
	if ctx == ctxLoose || ctx == ctxTight {
		if sc.header(a, r, name) {
			return
		}
	}
	if ctx == ctxLoose && sc.isCode() || ctx == ctxTight && sc.isCode() && !sc.shellAssign(a, r) {
		ctx = ctxCode
	}
	if ctx == ctxCode && s[r] != '"' && s[r] != '\'' && inString(s, a) {
		ctx = ctxTight
		if r > b+2 {
			ctx = ctxLoose
		}
	}
	sc.value(r, cls, name, ctx, kind)
}

// typeEnd skips a type annotation, `: str =`, and returns where the value starts, or 0.
func typeEnd(s string, q int) int {
	p := q
	for p < len(s) && p-q < 40 && (isAlnum(s[p]) || strings.IndexByte(" _&.<>[]|?*'", s[p]) >= 0) {
		p++
	}
	if p == q || p+1 >= len(s) || s[p] != '=' || s[p+1] == '=' || s[p-1] != ' ' {
		return 0
	}
	t := strings.TrimSpace(s[q:p])
	if t == "" || classesIn(t)&cDigit != 0 || strings.IndexByte(t, '\'') >= 0 {
		return 0
	}
	return p + 1
}

func nameInQuotes(s string, a int) bool {
	for p := a - 1; p >= 0 && a-p < 40; p-- {
		if isQuote(s[p]) {
			return true
		}
		if class[s[p]]&cTok == 0 && s[p] != '.' && s[p] != ':' {
			return false
		}
	}
	return false
}

func callBefore(s string, a int) bool {
	for k := 0; k < 60 && a > 1 && s[a-1] == '.'; k++ { // "javax.net.ssl.keyStorePassword"
		for a--; a > 0 && k < 60 && class[s[a-1]]&cIdent != 0; k++ {
			a--
		}
	}
	p := a - 1
	for p >= 0 && a-p < 4 && (isQuote(s[p]) || s[p] == '\\' || s[p] == ' ') {
		p--
	}
	return p >= 0 && (s[p] == '(' || s[p] == ',' && a-p < 4)
}

// inString reports whether position a is inside a double or single quoted string on its line.
func inString(s string, a int) bool { return openQuote(s, a) != 0 }

// openQuote returns the quote of that string, or 0.
func openQuote(s string, a int) byte {
	var q byte
	p := a
	for p > 0 && a-p < 300 && s[p-1] != '\n' {
		p--
	}
	for ; p < a; p++ {
		switch c := s[p]; {
		case c == '\\':
			p++
		case q == 0 && isQuote(c):
			q = c
		case c == q:
			q = 0
		}
	}
	return q
}

// shellAssign recognises NAME=value at the start of a command.
func (sc *scanner) shellAssign(a, r int) bool {
	s := sc.s
	if classesIn(s[a:r-1])&cLower != 0 {
		return strings.HasSuffix(s[max(0, a-7):a], "export ")
	}
	if a == 0 {
		return true
	}
	switch s[a-1] {
	case ' ', '\n', ';', '&', '?', '"', '\'', '-':
		return true
	}
	return false
}

type found struct {
	s, e int
	val  string
	q    byte
	ok   bool
}

func (sc *scanner) value(p, cls int, name string, ctx context, kind string) {
	v := sc.extract(p, ctx)
	if !v.ok {
		return
	}
	s := sc.s
	if v.q == 0 && ctx == ctxLoose {
		// A value may go on to the end of the line: passphrase: correct horse battery
		e := v.e
		for e < len(s) && e-v.e < 300 && s[e] != '\n' && s[e] != '\r' && class[s[e]] != 0 && !isQuote(s[e]) && s[e] != '\\' {
			e++
		}
		line := s[v.s:e]
		for _, c := range [...]string{" #", " //", " ;"} {
			if k := strings.Index(line, c); k > 0 {
				line = line[:k]
			}
		}
		line = strings.TrimRight(line, " \t")
		if len(line) > len(v.val) {
			if _, ok := acceptValue(cls, line, 0, ctx); ok && phrase(cls, line, ctx) && (cls == clsPassword || strings.Contains(kind+name, "nemonic") || strings.Contains(name, "phrase")) {
				v.e, v.val = v.s+len(line), line
			}
		}
	}
	sc.accept(v, cls, ctx, kind)
}

func (sc *scanner) accept(v found, cls int, ctx context, kind string) {
	g, ok := acceptValue(cls, v.val, v.q, ctx)
	if !ok {
		return
	}
	switch {
	case !g:
	case ctx == ctxCode || ctx == ctxProse:
		g = marked(v.val)
	case ctx == ctxLoose && v.q == 0 && letters(v.val): // a word: only if it is the whole value
		g = v.e >= len(sc.s) || class[sc.s[v.e]]&cBreak != 0 && sc.s[v.e] != ' '
	}
	sp := span{s: v.s, e: v.e, kind: kind, global: g}
	if v.val != sc.s[v.s:v.e] {
		sp.val = v.val
	}
	if g && strings.IndexByte(v.val, '\\') >= 0 {
		if u := unescape(v.val); u != v.val {
			sp.more = append(sp.more, u)
		}
	}
	if g && strings.IndexByte(v.val, '%') >= 0 && strings.IndexByte(v.val, ' ') < 0 {
		if u := unpercent(v.val); u != v.val && len(u) >= 6 {
			sp.more = append(sp.more, u)
		}
	}
	if d := v.val; g && len(d) >= 8 && len(d) < 4096 && len(d)%4 == 0 {
		if x := decode64(d); len(x) >= 6 && printable(x) && strings.IndexByte(string(x), ' ') < 0 {
			sp.more = append(sp.more, strings.TrimSpace(string(x)))
		}
	}
	sc.spans = append(sc.spans, sp)
	sc.keyDone = max(sc.keyDone, v.e)
}

func unescape(v string) string {
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		if v[i] == '\\' && i+1 < len(v) {
			i++
			switch v[i] {
			case 'n':
				b.WriteByte('\n')
				continue
			case 't':
				b.WriteByte('\t')
				continue
			case 'r':
				b.WriteByte('\r')
				continue
			}
		}
		b.WriteByte(v[i])
	}
	return b.String()
}

func unpercent(v string) string {
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		if v[i] == '%' && i+2 < len(v) {
			if d := decodeHex(v[i+1 : i+3]); d != nil {
				b.WriteByte(d[0])
				i += 2
				continue
			}
		}
		b.WriteByte(v[i])
	}
	return b.String()
}

const maxValue = 2048

// extract reads the value at p: quoted, unquoted, or pieces of both side by side.
func (sc *scanner) extract(p int, ctx context) (v found) {
	s := sc.s
	n := len(s)
	// Skip string prefixes: b"", f"", $'', @"".
	if p+1 < n && isQuote(s[p+1]) && strings.IndexByte("bBfFrRuU$@L", s[p]) >= 0 {
		p++
	}
	if p+2 < n && isQuote(s[p]) && s[p+1] == s[p] && s[p+2] == s[p] { // """x"""
		e := strings.Index(s[p+3:min(n, p+3+maxValue)], s[p:p+3])
		if e <= 0 {
			return
		}
		a, b := p+3, p+3+e
		for a < b && s[a] <= ' ' {
			a++
		}
		for b > a && s[b-1] <= ' ' {
			b--
		}
		return found{s: a, e: b, val: s[a:b], q: s[p], ok: b > a}
	}
	// An opening quote may itself be escaped, once or more.
	esc := 0
	for p+esc < n && s[p+esc] == '\\' && esc < 8 {
		esc++
	}
	if p+esc < n && isQuote(s[p+esc]) && (esc == 0 || esc%2 == 1) {
		q := s[p+esc]
		a := p + esc + 1
		e := closeQuote(s, a, q, esc)
		if e < 0 {
			// Not closed on this line: what is left of the line.
			e = a
			for e < n && e-a < maxValue && s[e] != '\n' && s[e] != '\r' {
				e++
			}
			return found{s: a, e: e, val: s[a:e], q: q, ok: e > a}
		}
		v = found{s: a, e: e, val: s[a:e], q: q, ok: e > a}
		if esc > 0 {
			return
		}
		// Quoted pieces may go on: "ab""cd", "ab"'cd', "ab"cd, 'it'\''s', "ab" + "cd".
		open := p
		for x := e + 1; x < n && x-a < maxValue; {
			c := s[x]
			switch {
			case c == '\\' && x+1 < n && s[x+1] == '\'' && ctx != ctxCode:
				v.val += "'"
				x += 2
				v.e = x
			case isQuote(c) && c != '`':
				y := closeQuote(s, x+1, c, 0)
				if y < 0 {
					return
				}
				v.val += s[x+1 : y]
				v.e = y
				if c != q {
					v.s, v.e = open, y+1
				}
				x = y + 1
			case class[c]&cTok != 0 && !after(s, x, "/>") && (ctx == ctxTight || ctx == ctxFlag):
				y := x
				for y < n && class[s[y]]&cTok != 0 {
					y++
				}
				v.val += s[x:y]
				v.s, v.e = open, y
				x = y
			default:
				// + or a line break between string literals
				y := joinEnd(s, x-1, false)
				if y == 0 || y >= n || !isQuote(s[x-1]) {
					return
				}
				z := closeQuote(s, y, s[y-1], 0)
				if z < 0 {
					return
				}
				v.val += s[y:z]
				v.e = z
				if s[y-1] != q {
					v.s, v.e = open, z+1
				}
				x = z + 1
			}
		}
		return
	}
	// Unquoted.
	e := p
	for e < n && e-p < maxValue {
		c := s[e]
		if class[c]&cBreak != 0 {
			if isQuote(c) && c != '`' && e > p && ctx != ctxCode && e+1 < n && class[s[e+1]]&(cAlnum|cSym) != 0 && (ctx == ctxTight || ctx == ctxFlag) && !inString(s, p) {
				// ab"cd"ef in a shell
				y := closeQuote(s, e+1, c, 0)
				if y > 0 {
					rest := y + 1
					for rest < n && class[s[rest]]&cTok != 0 {
						rest++
					}
					return found{s: p, e: rest, val: s[p:e] + s[e+1:y] + s[y+1:rest], ok: true}
				}
			}
			break
		}
		if c == '\\' {
			if e+1 >= n || strings.IndexByte("nrt\"'\\", s[e+1]) >= 0 {
				break
			}
			if s[e+1] == '\n' {
				break
			}
			e += 2
			continue
		}
		if strings.IndexByte("&;,|)}]<>", c) >= 0 {
			if e+1 >= n || c == '<' || c == '>' && e > p {
				break
			}
			d := s[e+1]
			if class[d]&cBreak != 0 || strings.IndexByte("&|)};,]", d) >= 0 || d == '\\' || ctx == ctxCode {
				break
			}
			// Another name=value: the end of this one.
			k := e + 1
			for k < n && k-e < 60 && (class[s[k]]&cIdent != 0 || s[k] == '.' || s[k] == ' ' && c == ';') {
				k++
			}
			if k < n && (s[k] == '=' || s[k] == ':') && k > e+1 {
				break
			}
		}
		if c == '#' && e > p && s[e-1] == ' ' {
			break
		}
		if c == '[' && strings.HasPrefix(s[e:], phOpen) {
			break
		}
		e++
	}
	e = min(e, n)
	x := e
	for x > p && (s[x-1] == ',' || s[x-1] == ';' || (ctx == ctxLoose || ctx == ctxProse) && s[x-1] == '.') {
		x--
	}
	return found{s: p, e: x, val: s[p:x], ok: x > p}
}

// closeQuote finds the quote that ends a string starting at a, opened with esc
// backslashes before the quote. Strings of more than a few lines do not count.
func closeQuote(s string, a int, q byte, esc int) int {
	lines := 0
	for i := a; i < len(s) && i-a < maxValue; i++ {
		switch s[i] {
		case '\n':
			if lines++; lines > 3 {
				return -1
			}
		case '\\':
			k := i
			for k < len(s) && s[k] == '\\' {
				k++
			}
			if esc > 0 && k-i == esc && k < len(s) && s[k] == q {
				return i
			}
			if (k-i)%2 == 1 && esc == 0 {
				if q == '\'' && k < len(s) && s[k] == '\'' && k+1 < len(s) && (s[k+1] == '\'') {
					return k // 'x\'' in a shell
				}
				k++
			}
			i = k - 1
		case q:
			if esc == 0 {
				return i
			}
			return -1
		}
	}
	return -1
}

// header handles names whose value is a whole header: Authorization, Cookie.
func (sc *scanner) header(a, r int, name string) bool {
	s := sc.s
	var buf [100]byte
	l := string(lowerInto(buf[:0], name))
	auth := l == "authorization" || l == "proxy-authorization" || l == "proxy_authorization" || l == "http_authorization"
	cookie := l == "cookie" || l == "set-cookie" || l == "cookies" || l == "http_cookie"
	if !auth && !cookie {
		return false
	}
	p := r
	var q byte
	esc := 0
	for p+esc < len(s) && s[p+esc] == '\\' && esc < 4 {
		esc++
	}
	if p+esc < len(s) && isQuote(s[p+esc]) {
		q = s[p+esc]
		p += esc + 1
	} else if s[p] == '\\' {
		return false
	}
	e := p
	for e < len(s) && e-p < 8192 && s[e] != '\n' && s[e] != '\r' && !isQuote(s[e]) && !(s[e] == '\\' && e+1 < len(s) && strings.IndexByte("nr\"'", s[e+1]) >= 0) {
		e++
	}
	if q == 0 && e < len(s) && s[e] == '"' && strings.Contains(s[p:e], "=") && !inString(s, a) { // Digest username="x", response="y"
		for e < len(s) && e-p < 4096 && s[e] != '\n' && s[e] != '\r' {
			e++
		}
	}
	v := strings.TrimRight(s[p:e], " ;,)")
	if q == 0 && sc.isCode() && !inString(s, a) || strings.Contains(v, phOpen) {
		return strings.Contains(v, phOpen) && strings.HasPrefix(strings.TrimLeft(v[min(len(v), strings.IndexByte(v+" ", ' ')):], " "), phOpen)
	}
	if auth {
		if k := strings.IndexByte(v, ' '); k > 0 && k < 24 && letters(v[:k]) {
			p += k + 1
			v = strings.TrimLeft(v[k+1:], " ")
			p = strings.Index(s[p:], v) + p
		}
		if len(v) < 4 || isRef(v, q) || commonWord(v) || letters(v) && score(v) < 60 && (len(v) < 6 || strings.IndexByte(v, ' ') >= 0) {
			return false
		}
		sp := span{s: p, e: p + len(v), kind: "auth", global: true}
		if d := decode64(v); printable(d) {
			if k := strings.IndexByte(string(d), ':'); k >= 0 {
				if _, ok := acceptValue(clsPassword, string(d[k+1:]), '"', ctxData); ok {
					sp.more = []string{string(d[k+1:])}
				}
			}
		}
		sc.spans = append(sc.spans, sp)
		sc.keyDone = max(sc.keyDone, p+len(v))
		return true
	}
	// Cookies: each value. Attributes such as Path=/ stay.
	any := false
	for x := p; x < p+len(v); {
		y := x
		for y < p+len(v) && s[y] != ';' {
			y++
		}
		if k := strings.IndexByte(s[x:y], '='); k > 0 {
			key := strings.ToLower(strings.TrimSpace(s[x : x+k]))
			val := s[x+k+1 : y]
			switch key {
			case "path", "domain", "expires", "max-age", "samesite", "secure", "httponly", "priority", "version":
			default:
				if len(val) >= 4 && !isRef(val, 0) && (!letters(val) || classify(key) != 0 || score(val) > 60) {
					sc.spans = append(sc.spans, span{s: x + k + 1, e: y, kind: "cookie", global: len(val) >= 8 && !letters(val)})
				}
				any = true
			}
		}
		x = y + 1
	}
	if any {
		sc.keyDone = max(sc.keyDone, p+len(v))
	}
	return any
}

// nextLine takes a value that stands alone on the line after its name.
func (sc *scanner) nextLine(p, cls int, kind string) {
	s := sc.s
	for p < len(s) && (s[p] == ' ' || s[p] == '\t') {
		p++
	}
	if strings.HasPrefix(s[p:], "- ") {
		p += 2
	}
	e := p
	for e < len(s) && e-p < 512 && s[e] != '\n' && s[e] != '\r' {
		e++
	}
	v := strings.TrimRight(s[p:e], " ")
	t := strings.Trim(v, `"'`)
	if len(t) < 5 || classesIn(t)&cDigit == 0 && score(t) < 60 || strings.IndexAny(t, " (){}<>=") >= 0 || !passwordLike(t) || sc.isCode() && !weakRandom(t) || strings.HasSuffix(t, ":") || strings.Contains(t, ": ") {
		return
	}
	if g, ok := acceptValue(cls, t, '"', ctxLoose); ok {
		a := p + strings.Index(v, t)
		sc.add(a, a+len(t), kind, g)
	}
}

// block takes a YAML block scalar: the lines at p that are indented deeper than the name.
func (sc *scanner) block(p, name, cls int, kind string) {
	s := sc.s
	ls := name
	for ls > 0 && s[ls-1] != '\n' && name-ls < 200 {
		ls--
	}
	indent := 0
	for s[ls+indent] == ' ' {
		indent++
	}
	start, end := -1, p
	for p < len(s) && p-end < 8192 {
		q := p
		for q < len(s) && s[q] == ' ' {
			q++
		}
		e := q + strings.IndexByte(s[q:min(len(s), q+maxValue)]+"\n", '\n')
		if q-p <= indent && e > q && s[q] != '\r' {
			break
		}
		if e > q {
			if start < 0 {
				start = q
			}
			end = e
		}
		p = e + 1
		if start >= 0 && end-start > 8192 {
			break
		}
	}
	if start < 0 {
		return
	}
	v := strings.TrimRight(s[start:min(end, len(s))], "\r\n ")
	if strings.HasPrefix(v, "-----BEGIN") {
		return
	}
	if g, ok := acceptValue(cls, v, '"', ctxLoose); ok {
		sc.add(start, start+len(v), kind, g)
	}
}

// list takes the quoted elements of ["a", "b"].
func (sc *scanner) list(p, cls int, kind string) {
	s := sc.s
	for k := 0; k < 50 && p < len(s); k++ {
		for p < len(s) && (s[p] <= ' ' || s[p] == ',') {
			p++
		}
		if p >= len(s) || !isQuote(s[p]) && s[p] != '\\' {
			return
		}
		v := sc.extract(p, ctxData)
		if !v.ok {
			return
		}
		if passwordLike(v.val) && (cls == clsPassword || weakRandom(v.val) || strongPassword(v.val)) {
			sc.accept(v, cls, ctxCode, kind)
		}
		p = v.e + 1
		if s[min(v.e, len(s)-1)] == '\\' {
			p++
		}
	}
}

// element takes the text of <password>x</password>, also with attributes or CDATA, and of
// <string name="password">x</string>.
func (sc *scanner) element(a, q, cls int, kind string, before byte) {
	s := sc.s
	if before == '/' {
		return
	}
	p := q + 1
	for p < len(s) && s[p] <= ' ' && p-q < 100 {
		p++
	}
	if strings.HasPrefix(s[p:], "<![CDATA[") {
		p += 9
	}
	e := p
	for e < len(s) && e-p < maxValue && s[e] != '<' && s[e] != ']' {
		e++
	}
	if e+1 >= len(s) || e == p || s[e] == '<' && s[e+1] != '/' && s[e+1] != '!' {
		return
	}
	v := strings.TrimSpace(s[p:e])
	if v == "" {
		return
	}
	ctx := ctxData
	if sc.isCode() {
		ctx = ctxCode
	}
	if g, ok := acceptValue(cls, v, '"', ctx); ok {
		sc.add(p, p+len(v), kind, g)
	}
}

// sibling takes V from name="password" value="V", {name: DB_PASSWORD, value: V} and
// variable "db_password" { default = "V" }.
func (sc *scanner) sibling(a, q, cls int, kind string) {
	s := sc.s
	if cls < clsToken {
		return
	}
	left := s[max(0, a-24):a]
	var buf [24]byte
	l := string(lowerInto(buf[:0], left))
	if !strings.Contains(l, "name") && !strings.Contains(l, "key") && !strings.Contains(l, "variable") && !strings.Contains(l, "output") && !strings.Contains(l, "id") && !strings.Contains(l, "var") {
		return
	}
	win := s[q:min(len(s), q+240)]
	for at := 0; at < len(win); {
		k := strings.IndexAny(win[at:], "vVd}")
		if k < 0 {
			return
		}
		at += k
		if win[at] == '}' {
			return
		}
		w := 0
		switch t := win[at:]; {
		case strings.HasPrefix(t, "value") || strings.HasPrefix(t, "Value"):
			w = 5
		case strings.HasPrefix(t, "default"):
			w = 7
		}
		if w == 0 || at > 0 && isAlnum(win[at-1]) {
			at++
			continue
		}
		p := q + at + w
		for p < len(s) && (isQuote(s[p]) || s[p] == ' ' || s[p] == '\\') && p-q < 300 {
			p++
		}
		if p < len(s) && (s[p] == ':' || s[p] == '=') {
			p++
			for p < len(s) && s[p] == ' ' {
				p++
			}
			if p < len(s) && s[p] != '\n' {
				sc.value(p, cls, "value", ctxData, kind)
			}
			return
		}
		if p < len(s) && s[p] == '>' { // <name>password</name><value>x</value>
			sc.element(p, p, cls, kind, 0)
			return
		}
		at += w
	}
}

// cell takes the next cell of a table row: | password | x |
func (sc *scanner) cell(p, cls int, kind string) {
	s := sc.s
	e := p
	for e < len(s) && e-p < 300 && s[e] != '|' && s[e] != '\n' {
		e++
	}
	v := strings.Trim(s[p:e], " `*\"\t\r")
	if v == "" || strings.IndexByte(v, ' ') >= 0 || !passwordLike(v) || classesIn(v)&cAlnum == 0 {
		return
	}
	if g, ok := acceptValue(cls, v, '"', ctxLoose); ok {
		a := p + strings.Index(s[p:e], v)
		sc.add(a, a+len(v), kind, g)
	}
}

// table reads the column under a CSV or table heading.
func (sc *scanner) table(a, b, cls int, kind string) {
	s := sc.s
	if cls < clsToken || sc.isCode() {
		return
	}
	ls := a
	for ls > 0 && s[ls-1] != '\n' && a-ls < 400 {
		ls--
	}
	le := b
	for le < len(s) && s[le] != '\n' && le-b < 400 {
		le++
	}
	if le >= len(s) || s[le] != '\n' {
		return
	}
	head := strings.TrimRight(s[ls:le], "\r")
	sep := byte(0)
	for _, c := range []byte(",\t|;") {
		if strings.IndexByte(head, c) >= 0 {
			sep = c
			break
		}
	}
	if sep == 0 || sep == ',' && strings.Contains(head, ", ") {
		return
	}
	for i := 0; i < len(head); i++ {
		if c := head[i]; !isAlnum(c) && c != sep && strings.IndexByte(" _-\"", c) < 0 {
			return
		}
	}
	if ls != sc.tableHead {
		if ls < sc.tableEnd {
			return
		}
		sc.tableHead, sc.tableCols = ls, 0
	}
	if sc.tableCols++; sc.tableCols > 8 {
		return
	}
	col := strings.Count(s[ls:a], string(sep))
	cols := strings.Count(head, string(sep)) + 1
	for p, rows := le+1, 0; p < len(s) && rows < 1000; rows++ {
		e := p + strings.IndexByte(s[p:min(len(s), p+2048)]+"\n", '\n')
		row := strings.TrimRight(s[p:e], "\r")
		sc.tableEnd = e
		if strings.Count(row, string(sep))+1 != cols || strings.Contains(row, "(") {
			return
		}
		x := p
		for k := 0; k < col; k++ {
			x += strings.IndexByte(s[x:e], sep) + 1
		}
		y := x + strings.IndexByte(s[x:p+len(row)]+string(sep), sep)
		cell := s[x:y]
		v := strings.Trim(cell, " \"'`")
		if strings.Trim(v, "-: ") != "" {
			if g, ok := acceptValue(cls, v, '"', ctxData); ok {
				x += strings.Index(cell, v)
				sc.add(x, x+len(v), kind, g)
			}
		}
		p = e + 1
	}
}

// prose handles names followed by a space: "password is x", "password x", ENV PASSWORD x.
func (sc *scanner) prose(a, q, cls int, kind, name string) {
	s := sc.s
	if s[q] == '=' || s[q] == ':' || s[q] == '&' || s[q] == '|' || sc.depth == 3 || a > 0 && s[a-1] == '/' {
		return
	}
	if a > 3 && (after(s, a-3, "-e ") || a > 6 && after(s, a-6, "--env ")) {
		return // docker run -e PASSWORD image
	}
	if name == "secret" || name == "secrets" { // kubectl get secret name
		w := s[max(0, a-12):a]
		for _, x := range [...]string{"get ", "describe ", "delete ", "edit ", "patch ", "create ", "apply ", "label ", "annotate "} {
			if strings.HasSuffix(w, x) {
				return
			}
		}
	}
	bare := len(name) <= 6 && (strings.EqualFold(name, "pass") || strings.EqualFold(name, "passes") || strings.EqualFold(name, "passed")) // mostly the verb
	if isQuote(s[q]) {
		v := sc.extract(q, ctxData)
		if v.ok && (cls == clsPassword && !sc.isCode() && !bare || passwordLike(v.val) && !(bare && strings.IndexByte(v.val, '=') > 0)) && strings.IndexByte(v.val, ' ') < 0 {
			ctx := ctxProse
			if sc.isCode() {
				ctx = ctxCode
			}
			sc.accept(v, cls, ctx, kind)
		}
		return
	}
	digit := func(v string) bool { return !bare || classesIn(v)&cDigit != 0 }
	conf := false // NAME value, by position: a configuration line or a set command
	ls := a
	for ls > 0 && s[ls-1] != '\n' && a-ls < 200 {
		ls--
	}
	pre := strings.TrimSpace(s[ls:a])
	if pre == "" || pre == "ENV" || pre == "ARG" || pre == "export" {
		e := q
		for e < len(s) && class[s[e]]&cBreak == 0 {
			e++
		}
		conf = !sc.isCode() && !strings.HasSuffix(name, "words") && (e == len(s) || s[e] == '\n' || s[e] == '\r' || pre == "ENV")
	} else {
		w := pre[strings.LastIndexAny(pre, " \t")+1:]
		conf = w == "set" || w == "setx" || w == "SET" || w == "put" || strings.Contains(pre, "login ") && strings.Contains(pre, "machine ")
	}
	p := q
	prev := false                                  // the word before links the name to a value
	if name == "PASSWORD" && after(s, q, "FOR ") { // SQL: SET PASSWORD FOR 'a'@'b' = 'x'
		if k := strings.Index(s[q:min(len(s), q+120)], "= "); k > 0 {
			sc.value(q+k+2, cls, name, ctxData, kind)
		}
		return
	}
	for words := 0; words < 8 && p < len(s) && p-q < 100; words++ {
		e := p
		for e < len(s) && class[s[e]]&cBreak == 0 {
			e++
		}
		w := s[p:e]
		t := strings.TrimRight(w, ".,;:)?")
		if t == "" {
			return
		}
		if w[len(w)-1] == ':' {
			// "password for admin: x"
			if e < len(s) && s[e] == ' ' && !sc.isCode() {
				sc.value(e+1, cls, name, ctxLoose, kind)
			}
			return
		}
		link := false
		switch t {
		case "is", "was", "be", "to", "=", "are", "as", "set", "now", "changed", "currently", "still", "called", "equals", "being", "with", "ist", "es", "est", "jest":
			link = true
		}
		if !link && !inList(plainWords, t) {
			t = strings.Trim(t, "*")
			if conf && words < 3 && strings.HasPrefix(t, "--") || len(t) == 1 && t[0] >= '0' && t[0] <= '9' { // rootpw --plaintext x, password 7 x
				for p = e; p < len(s) && s[p] == ' '; p++ {
				}
				prev = true
				continue
			}
			if t == "" || t[0] == '-' || t[0] == '[' || strings.EqualFold(name, "pass") && strings.IndexByte(t, '=') > 0 {
				return
			}
			if passwordLike(t) && len(t) >= 6 && digit(t) || conf && words == 0 && cls == clsPassword && len(t) >= 4 {
				if words > 0 && !prev && !(linked(s[q:p]) && words < 3) {
					return
				}
				p += strings.Index(w, t)
				end := p + len(t)
				g, ok := acceptValue(cls, t, 0, ctxProse)
				if conf && !ok && !codeish(t) {
					g, ok = acceptValue(cls, t, '"', ctxFlag)
				}
				if ok && !codeish(t) && strings.IndexAny(t, "()<>{}\\") < 0 {
					sc.add(p, end, kind, g && marked(t))
					sc.keyDone = max(sc.keyDone, end)
				}
				return
			}
			// "the password is swordfish." at the end of a sentence
			if words > 0 && cls == clsPassword && !bare && linkedIs(s[q:p]) && name[len(name)-1] != 's' && (e == len(s) || s[e] == '\n' || w != t) && letters(t) && len(t) >= 5 && !sc.isCode() && !participle(t) {
				sc.add(p, p+len(t), kind, len(t) >= 7)
				return
			}
		}
		prev = link
		if strings.IndexByte(".;?", w[len(w)-1]) >= 0 || e >= len(s) || s[e] == '\n' {
			return
		}
		p = e
		for p < len(s) && (s[p] == ' ' || s[p] == '\t') {
			p++
		}
		if p < len(s) && isQuote(s[p]) && (link || words > 0 && linked(s[q:p])) {
			v := sc.extract(p, ctxData)
			if v.ok && strings.IndexByte(v.val, ' ') < 0 && digit(v.val) {
				sc.accept(v, cls, ctxProse, kind)
			}
			return
		}
	}
}

// loose takes the next word if it looks like a password.
func (sc *scanner) loose(p, cls int, kind string) {
	v := sc.extract(p, ctxProse)
	if v.ok && passwordLike(v.val) && classesIn(v.val)&cDigit != 0 && len(v.val) >= 6 && strings.IndexAny(v.val, " (){}<>/") < 0 && !sc.isCode() {
		sc.accept(v, cls, ctxProse, kind)
	}
}

func linked(s string) bool {
	for _, w := range [...]string{"is ", "with ", "was ", "to ", "be ", "= ", "as ", "ist ", "es ", "est ", "jest "} {
		if strings.HasPrefix(s, w) || strings.Contains(s, " "+w) {
			return true
		}
	}
	return false
}

func linkedIs(s string) bool {
	return strings.HasPrefix(s, "is ") || strings.HasPrefix(s, "was ") || strings.Contains(s, " is ") || strings.Contains(s, " was ")
}

func participle(w string) bool {
	return strings.HasSuffix(w, "ed") || strings.HasSuffix(w, "ing") || strings.HasSuffix(w, "able") || strings.HasSuffix(w, "ly") || strings.HasSuffix(w, "ible") || strings.HasSuffix(w, "sensitive")
}

// proseBefore takes the value from "use x as the password" and "x is the password".
func (sc *scanner) proseBefore(a, cls int, kind string) {
	s := sc.s
	if cls < clsToken {
		return
	}
	p := a
	for k := 0; k < 4; k++ {
		for p > 0 && s[p-1] == ' ' && a-p < 60 {
			p--
		}
		e := p
		for p > 0 && class[s[p-1]]&cBreak == 0 && a-p < 100 {
			p--
		}
		w := s[p:e]
		if w == "" {
			return
		}
		if (w == "is" || w == "as") && p > 1 && s[p-1] == ' ' {
			e = p - 1
			for e > 0 && isQuote(s[e-1]) {
				e--
			}
			p = e
			for p > 0 && class[s[p-1]]&cBreak == 0 && e-p < 200 {
				p--
			}
			for p < e && isQuote(s[p]) {
				p++
			}
			v := s[p:e]
			word := w == "as" && cls >= clsSecret && len(v) >= 6 && letters(v) && !commonWord(v) && !participle(v) && !sc.isCode()
			if (passwordLike(v) || word) && len(v) >= 6 && !codeish(v) && strings.IndexAny(v, "()<>{}/\\") < 0 {
				if g, ok := acceptValue(cls, v, '"', ctxProse); ok {
					sc.add(p, e, kind, g && marked(v))
				}
			}
			return
		}
		switch w {
		case "the", "a", "an", "my", "our", "your", "admin", "root", "db", "new", "temporary", "default", "user", "database":
		default:
			return
		}
	}
}
