package redact

import (
	"strings"
	"unicode/utf8"
)

// noun is a word that announces a password in some language.
type noun struct {
	w      string
	direct bool // the password may come right after it
}

var nouns = [...]noun{
	{"password", true}, {"passphrase", true}, {"passwort", true}, {"passwd", true}, {"passcode", true}, {" pw", true}, {" pwd", true}, {" psk", true}, {"kennwort", true},
	{" pass", false}, {"passkey", false}, {"credential", false}, {"wifi key", false}, {"wi-fi key", false}, {"wireless key", false}, {"api key", false}, {"license key", false}, {"secret key", false}, {"encryption key", false}, {"access key", false}, {"signing key", false},
	{"snmp-server community", true}, {"snmp community", true}, {"rocommunity", true}, {"rwcommunity", true}, {"isakmp key", true}, {"tacacs-server key", true}, {"radius-server key", true}, {"key-string", true}, {"pre-shared-key", true}, {"preshared key", true}, {"pre-shared key", true},
	{"jwt secret", true}, {"client secret", true}, {"shared secret", true}, {"api secret", true}, {"webhook secret", true}, {"signing secret", true},
	{"secret", false}, {"token", false}, {"recovery key", false}, {"login is", false}, {"cracked", false},
	// Dutch, Swedish, Norwegian, Danish, Icelandic, French, Spanish, Catalan, Portuguese, Italian, Romanian
	{"wachtwoord", true}, {"lösenord", true}, {"passord", true}, {"adgangskode", true}, {"kodeord", true}, {"lykilorð", true}, {"mot de passe", true}, {"contraseña", true}, {"contrasenya", true}, {"palavra-passe", true}, {"senha", true}, {" clave", true}, {"parola", true}, {"parolă", true}, {" mdp", true},
	// Polish, Czech, Slovak, Croatian, Slovenian, Hungarian, Finnish, Estonian, Latvian, Lithuanian, Turkish, Albanian
	{"hasło", true}, {"hasła", true}, {"hasłem", true}, {"heslo", true}, {"lozinka", true}, {"geslo", true}, {"jelszó", true}, {"jelszav", true}, {"salasana", true}, {"parool", true}, {"slaptažodis", true}, {"şifre", true}, {"sifre", true}, {"fjalëkalim", true},
	// Russian, Ukrainian, Bulgarian, Greek, Hebrew, Arabic, Persian, Hindi
	{"парол", true}, {"Парол", true}, {"κωδικός", true}, {"Κωδικός", true}, {"סיסמה", true}, {"הסיסמה", true}, {"كلمة المرور", true}, {"كلمة السر", true}, {"رمز عبور", true}, {"पासवर्ड", true},
	// Vietnamese, Indonesian, Thai, Korean, Japanese, Chinese
	{"mật khẩu", true}, {"kata sandi", true}, {"รหัสผ่าน", true}, {"비밀번호", true}, {"암호", true}, {"パスワード", true}, {"暗証番号", true}, {"合言葉", true}, {"密码", true}, {"密碼", true}, {"口令", true},
}

// links are words between "password" and the password itself.
const links = " it's from is was are be to = as : := -> => → with equals ist war lautet zu mit est es son era é foi è era este är er är var to jest to: je bo on - — – это: это 'это' є е είναι הוא هو है là adalah คือ use try using type enter say send now value reads being set changed via par con com de: em: "

// people are words after which a name comes, not a password.
const people = " for of user username account login email host database db server service für de del do di van av для для_ "

// speech looks for passwords in sentences: "root password sunflower", "Das Passwort lautet
// Regenschirm". Only for short texts that are not source code.
func (sc *scanner) speech(l string) {
	for i := range nouns {
		n := &nouns[i]
		if !sc.grams.has(strings.TrimPrefix(n.w, " ")) {
			continue
		}
		for at, k := 0, 0; k < 12; k++ {
			w := strings.TrimPrefix(n.w, " ")
			x := strings.Index(l[at:], w)
			if x < 0 {
				break
			}
			a := at + x
			at = a + len(w)
			b := at
			if n.w[0] < 0x80 && n.w[0] != ' ' && a > 0 && isAlnum(l[a-1]) && n.w != "senha" {
				continue
			}
			if after(sc.s, a, "PASS") && n.w == " pass" { // test output
				continue
			}
			if n.w[0] == ' ' && a > 0 && (class[l[a-1]]&cIdent != 0 || l[a-1] >= 0x80) {
				continue
			}
			// The end of the word: plurals and other endings.
			for b < len(l) && (class[l[b]]&(cUpper|cLower) != 0 || l[b] >= 0x80 && n.w[0] < 0x80 || l[b] >= 0x80 && n.w[0] >= 0xc3 && n.w[0] < 0xd8 && l[b] >= 0xc3 && l[b] < 0xd8 || l[b] >= 0x80 && l[b] < 0xc0) {
				b++
			}
			if b-at > 1 && n.w[0] == 'p' && strings.HasPrefix(l[at:b], "less") || n.w[0] < 0x80 && (b-at > 2 && l[a] < 0x80 && n.w != "contrase" || b > at && class[sc.s[at]]&cUpper != 0 && class[sc.s[at-1]]&cLower != 0) || n.w == " pass" && b-at > 0 || b-at > 6 && n.w[0] < 0x80 {
				continue
			}
			sc.sentence(a, b, n)
		}
	}
}

// particles end nouns or begin values where words are not set apart: Chinese, Japanese, Korean.
var particles = [...]string{"为", "為", "是", "は", "が", "を", "는", "은", "가", "이", "：", ":", "「", "『", "“", "”", "\"", "'", "`", "を"}

func (sc *scanner) sentence(a, b int, n *noun) {
	s := sc.s
	east := n.w[0] >= 0xe0
	linked, quotedAfter, loose := false, false, false
	told := false // the link says what the password is: "is", ":", "->"
	prev := ""
	p := b
	if a >= len(phOpen) && s[a-len(phOpen):a] == phOpen {
		return
	}
	if a > 7 && (s[a-1] == '-' || s[a-1] == '_') && len(n.w) >= 6 { // Quartz19X-password.txt
		x := a - 1
		for x > 0 && a-x < 40 && class[s[x-1]]&cAlnum != 0 {
			x--
		}
		if v := s[x : a-1]; len(v) >= 6 && classesIn(v)&cDigit != 0 && classesIn(v)&(cUpper|cLower) != 0 && !ordinary(v) && !hexOnly(v) && (x == 0 || s[x-1] == '/' || class[s[x-1]]&cBreak != 0) {
			sc.add(x, a-1, "password", true)
		}
	}
	if p < len(s) && s[p] == ':' {
		linked, told = true, true
		p++
	}
	if p < len(s) && s[p] == '-' && len(n.w) >= 6 { // a file named password-x7y8z9.txt
		e := p + 1
		for e < len(s) && class[s[e]]&cAlnum != 0 {
			e++
		}
		if v := s[p+1 : e]; len(v) >= 6 && classesIn(v)&cDigit != 0 && classesIn(v)&(cUpper|cLower) != 0 && !ordinary(v) && !hexOnly(v) {
			sc.add(p+1, e, "password", true)
		}
		return
	}
	if p < len(s) && (s[p] == '=' || s[p] == '_' || s[p] == '-' || s[p] == '/' || s[p] == '.' && !(p+1 < len(s) && s[p+1] == ' ')) && !east {
		return
	}
	if a > 0 && (s[a-1] == '-' && (b >= len(s) || s[b] != ' ' || a < 3 || !isAlnum(s[a-2])) || s[a-1] == '_' && !(b < len(s) && s[b] == ' ' && class[s[b-1]]&cUpper != 0) || s[a-1] == '/' || s[a-1] == '.' || s[a-1] == '$' || s[a-1] == '=' || s[a-1] == '<') {
		return
	}
	near := strings.ToLower(s[max(0, a-60):a])
	who := strings.Contains(near, "user") || strings.Contains(near, "login") || strings.Contains(near, "admin") || strings.Contains(near, "account")
	if f := strings.Fields(strings.NewReplacer(",", " ", " and ", " ", " with ", " ").Replace(near)); n.direct && len(f) >= 2 {
		if u := strings.Trim(f[len(f)-2], ":("); u == "user" || u == "username" || u == "login" || u == "as" || u == "account" || strings.IndexByte(f[len(f)-1], '@') > 0 { // "user bob and password x"
			linked, told = true, true
		}
	}
	if n.w == "secret" { // the secret ingredient is cinnamon
		if w := s[min(len(s), p+1):min(len(s), p+30)]; p < len(s) && s[p] == ' ' {
			if k := strings.IndexByte(w, ' '); k > 2 && letters(w[:k]) && ordinary(w[:k]) == false && !inList(links, lowerOf(w[:k])) && strings.HasPrefix(w[k:], " is ") {
				return
			}
		}
	}
	if n.w == "secret" && (after(s, p, " santa") || after(s, p, " to ") || after(s, p, " of ") || after(s, p, " behind ")) { // the secret to good bread
		return
	}
	for words := 0; words < 9 && p < len(s); words++ {
		for p < len(s) && (s[p] == ' ' || s[p] == '\t' || s[p] == '(' || s[p] == '*' || s[p] == ',' && words > 0) {
			p++
		}
		if east {
			for again := true; again; {
				again = false
				for _, x := range particles {
					if after(s, p, x) {
						p += len(x)
						linked, again = true, true
					}
				}
				for p < len(s) && s[p] == ' ' {
					p++
					again = true
				}
			}
		}
		if p >= len(s) || s[p] == '\n' {
			return
		}
		if isQuote(s[p]) || after(s, p, "“") || after(s, p, "«") || after(s, p, "„") || after(s, p, "‘") {
			q, z := p+1, -1
			if isQuote(s[p]) {
				z = closeQuote(s, q, s[p], 0)
			} else {
				_, k := utf8.DecodeRuneInString(s[p:])
				q = p + k
				for _, c := range [...]string{"”", "»", "“", "’"} {
					if x := strings.Index(s[q:min(len(s), q+100)], c); x > 0 && (z < 0 || q+x < z) {
						z = q + x
					}
				}
			}
			if z < 0 || z == q {
				return
			}
			v := s[q:z]
			if inList(people, strings.ToLower(prev)) && !linked {
				p, prev = z+1, ""
				continue
			}
			if words == 0 && !linked && isQuote(s[p]) && p == b { // 'password' closes here
				return
			}
			if sc.spoken(v, true, linked || words == 0, told) {
				sc.add(q, z, "password", len(v) >= 6 && !ordinary(v))
			}
			quotedAfter = true
			if !linked && words > 0 {
				return
			}
			p, prev = z+1, ""
			if !sc.another(&p) {
				return
			}
			linked = true
			continue
		}
		e := p
		for e < len(s) && (class[s[e]]&cBreak == 0 || s[e] == '\'' && e > p && class[s[e-1]]&(cUpper|cLower) != 0 && e+1 < len(s) && class[s[e+1]]&cLower != 0) && !after(s, e, "，") && !after(s, e, "。") && !after(s, e, "です") && !after(s, e, "」") {
			e++
		}
		w := s[p:e]
		t := strings.TrimRight(w, ".,;:!?)*")
		if strings.HasSuffix(w, "!") && classesIn(w)&cDigit != 0 {
			t = strings.TrimRight(w, ".,;:?)*")
		}
		if len(t) == 1 && t[0] >= '0' && t[0] <= '9' { // password 7 x, in routers
			linked = true
			p = e
			continue
		}
		if t == "" {
			linked = linked || w == ":" || w == "="
			told = told || w == ":" || w == "="
			p = e
			continue
		}
		low := strings.ToLower(t)
		if words > 0 && w[len(w)-1] == ':' && isOther(low) { // "Token scopes: "
			return
		}
		if inList(links, low) {
			linked = true
			if words > 1 && inList(" with using use as try ", low) || words > 4 {
				loose = true // "password hashing with sane parameters"
			}
			told = inList(" it's is was : = := -> => → equals ist war lautet es son era é è ", low)
			prev = low
			p = e
			if w != t && w[len(w)-1] != ':' {
				return
			}
			continue
		}
		stop := strings.IndexByte(".;!?", w[len(w)-1]) >= 0
		if (linked || words == 0 && (n.direct || who)) && !inList(people, prev) {
			if e := sc.saying(p); e > 0 && (told || words == 0 && n.direct) {
				sc.add(p, e, "password", true)
				return
			}
			if v := t; prev != "" && classesIn(prev)&(cDigit|cUpper|cLower) == cDigit && lettersOnly(v) && len(prev) < 4 {
				return // 12 participants
			} else if words > 0 && (!told || prev != "" && classesIn(prev)&cDigit != 0) && n.w[0] < 0x80 && lettersOnly(v) && class[v[0]]&cLower != 0 && !inList(links, prev) && !sc.foreign(n.w) {
				// "the password reset link was sent to the customer"
			} else if !(loose && !told && letters(v) && class[v[0]]&cLower != 0) && sc.spoken(v, false, linked, told) && !(n.w == " pass" && !linked && !who) {
				if (east || sc.foreign(n.w)) && (lettersOnly(v) || strings.Contains(v, "文字")) && !sc.plausible(v, p+len(v), linked, told, east) {
					return
				}
				end := p + len(v)
				sc.add(p, end, "password", len(v) >= 6 && (marked(v) || linked && !ordinary(v)))
				p = end
				prev = ""
				if !sc.another(&p) {
					return
				}
				linked = true
				continue
			}
		}
		if w[len(w)-1] == ':' {
			linked, told = true, true
		} else if stop || quotedAfter || strings.IndexAny(t, "(){}=<>$") >= 0 {
			return
		}
		if inList(people, low) {
			linked = false
		}
		prev = low
		p = e
	}
}

// foreign reports whether w, one of nouns, is not English.
func (sc *scanner) foreign(w string) bool {
	all, _, _ := senses(w)
	return all&lexF != 0 || w[0] >= 0x80
}

// plausible reports whether v, a plain word behind a noun of another language, can be a
// password: "пароль подсолнух.", but not "пароль должен быть".
func (sc *scanner) plausible(v string, e int, linked, told, east bool) bool {
	if all, _, _ := senses(v); all != 0 || classesIn(v)&cDigit != 0 && strings.Contains(v, "文字") {
		return false
	}
	if v[0] >= 0xe0 {
		for _, w := range [...]string{"必", "错", "錯", "不", "忘", "正し", "変更", "修改", "重置", "长度", "場合", "設定", "入力", "一致", "以上", "이상", "어야", "합니다", "습니다", "세요", "나요", "登録", "设置", "设定", "输入", "입력", "변경", "틀", "잊"} {
			if strings.Contains(v, w) {
				return false
			}
		}
		return told || linked && len(v) <= 18
	}
	return linked || east || strings.IndexByte(".,;!)(\n\r", e1(sc.s, e)) >= 0
}

// saying returns the end of a passphrase of several words that starts at p and goes on to
// the end of the sentence, or 0: "the passphrase is quiet river stones".
func (sc *scanner) saying(p int) int {
	s := sc.s
	lim := lineNear(s, p)
	words, strange, e := 0, 0, p
	for q := p; q < lim; {
		x := q
		for x < lim && class[s[x]]&(cUpper|cLower) != 0 {
			x++
		}
		w := s[q:x]
		if w == "" && words >= 2 { // "Velour Mongoose 5"
			for x < lim && x-q < 5 && class[s[x]]&cDigit != 0 {
				x++
			}
			if x > q && (x == lim || strings.IndexByte(".,;)", s[x]) >= 0) {
				e = x
				break
			}
			return 0
		}
		if len(w) < 3 || inList(" the and are was for not with that this from has have but you when which will can must should were too now only has never ", lowerOf(w)) {
			return 0
		}
		words++
		if !ordinaryPart(w) {
			strange++
		}
		e = x
		if x == lim || strings.IndexByte(".,;)", s[x]) >= 0 {
			break
		}
		if s[x] != ' ' || words == 6 {
			return 0
		}
		q = x + 1
	}
	if words < 2 || strange*2 < words {
		return 0
	}
	return e
}

// another moves on to a second password: "from x to y", "a or b".
func (sc *scanner) another(p *int) bool {
	s := sc.s
	for q := *p; q < len(s) && q-*p < 3; q++ {
		for _, w := range [...]string{" to ", " or ", " then ", " and then ", " and ", " / ", " auf ", " a ", " en "} {
			if after(s, q, w) {
				*p = q + len(w)
				return true
			}
		}
	}
	return false
}

// spoken reports whether v can be a password that a sentence tells.
func (sc *scanner) spoken(v string, quoted, linked, told bool) bool {
	n := len(v)
	if n < 4 || n > 100 || v[0] == ' ' || v[n-1] == ' ' || isRef(v, '"') || isPath(v) || strings.Contains(v, phOpen) || strings.Contains(v, "://") || strings.IndexAny(v, "<>{}=\n\\") >= 0 && !quoted {
		return false
	}
	c := classesIn(v)
	if c&cAlnum == 0 && v[0] < 0x80 {
		return false
	}
	if strings.IndexByte(v, ' ') >= 0 {
		if quoted && linked && len(v) < 60 && strings.Count(v, " ") < 8 && !trouble(v) && !spokenField(v) && strings.IndexAny(v, ".:,!?()<>$%=/") < 0 {
			return true
		}
		return quoted && !ordinary(v) && phrase(clsPassword, v, ctxData)
	}
	if commonWord(v) {
		return told && !inList(plainWords, lowerOf(v))
	}
	if !quoted && strings.IndexAny(v, "()/|,[]") >= 0 {
		return false
	}
	if c&(cUpper|cLower) == 0 && v[0] < 0x80 { // numbers belong to PINs
		return linked && c&cDigit != 0 && n >= 6 && n <= 20 && strings.IndexAny(v, ".:-") < 0
	}
	if k := strings.LastIndexByte(v, '.'); k > 0 && n-k <= 5 && !quoted && !strangeWords(strings.ReplaceAll(v, ".", "-")) && classesIn(v[k:])&(cUpper|cLower) != 0 && !(told && k+1 < n && class[v[k+1]]&cUpper != 0 && class[v[0]]&cUpper != 0) { // a file or host name
		return false
	}
	if ordinary(v) {
		if c&cDigit != 0 && linked && n >= 6 && strings.IndexAny(v, "./") < 0 && class[v[0]]&cAlnum != 0 { // admin123, NewOne22
			return !hashAlgo(v) && class[v[1]]&cDigit == 0 && !(n < 8 && strings.IndexByte(v, '-') > 0)
		}
		return told && strings.IndexAny(v, "._-") < 0 && capitals(v) >= 2 && letters(v) && c&cLower != 0 // OneRingToRuleThemAll
	}
	if !quoted && !linked { // PasswordResetForm, db_password, some-flag
		if strings.IndexByte(v, '_') >= 0 && letters(v) {
			return false
		}
		for i := n - 1; i > 0; i-- { // the last word decides
			if class[v[i]]&cUpper != 0 && class[v[i-1]]&cLower != 0 && c&cDigit == 0 {
				if ordinaryPart(v[i:]) {
					return false
				}
				break
			}
		}
		if len(v) < 5 && c&cDigit == 0 {
			return false
		}
	}
	return !hashAlgo(v)
}

func capitals(v string) (n int) {
	for i := 0; i < len(v); i++ {
		if class[v[i]]&cUpper != 0 && (i == 0 || class[v[i-1]]&cUpper == 0) {
			n++
		}
	}
	return
}

func hashAlgo(v string) bool {
	var b [16]byte
	if len(v) > 14 {
		return false
	}
	l := string(lowerInto(b[:0], v))
	return inList(" md5 md4 sha1 sha224 sha256 sha384 sha512 sha3 blake2 blake2b blake3 bcrypt argon2 argon2i argon2id pbkdf2 scrypt oauth2 oauth1 http2 tls1 ed25519 rs256 hs256 es256 utf8 utf16 base64 base32 base58 x509 pkcs8 pkcs12 pkcs1 pkcs5 pkcs7 ipv4 ipv6 ec2 s3 k8s i18n l10n a11y e2e log4j python3 node18 node20 node22 h264 mp4 win32 win64 x86 amd64 arm64 2fa totp hotp fido2 webauthn u2f ntlmv2 oidc ", l)
}

// numbers takes PINs, one-time codes and lock combinations: "PIN 4471", "code is 559 102".
func (sc *scanner) numbers(l string) {
	s := sc.s
	for _, w := range [...]string{"pin", "otp", "cvv", "cvc", "puk", "tan", "code", "combination", "combo", "passcode"} {
		if !sc.grams.has(w) {
			continue
		}
		for at, k := 0, 0; k < 12; k++ {
			x := strings.Index(l[at:], w)
			if x < 0 {
				break
			}
			a := at + x
			at = a + len(w)
			if a > 0 && isAlnum(l[a-1]) && w != "code" || at < len(l) && isAlnum(l[at]) && l[at] != 's' {
				continue
			}
			if w == "tan" && s[a:at] != "TAN" {
				continue
			}
			card := sc.near(a, "card") || sc.near(a, "exp ")
			if w == "code" && !card {
				b := strings.TrimRight(l[max(0, a-24):a], " -_")
				b = b[strings.LastIndexAny(b, " \n\t(\"'-_>")+1:]
				if f := l[at:]; strings.HasPrefix(f, " d'acc") || strings.HasPrefix(f, " secret") || strings.HasPrefix(f, " confid") || strings.HasPrefix(f, " de s") || strings.HasPrefix(f, " de v") || strings.HasPrefix(f, " pin") || strings.HasPrefix(f, " di ver") || strings.HasPrefix(f, " for the") && strings.Contains(l, "door") {
				} else if !inList(" verification security access door gate alarm pin otp one-time time onetime login auth authentication 2fa mfa sms confirmation entry unlock pairing pair voicemail safe lock locker garage keypad recovery backup reset signin factor authenticator app panel vault my the your secret new old lift building ", b) || (b == "the" || b == "my" || b == "your" || b == "app" || b == "new" || b == "old") && !strings.Contains(l, "verif") && !strings.Contains(l, "log") && !strings.Contains(l, "2fa") && !strings.Contains(l, "door") && !strings.Contains(l, "sms") {
					continue
				}
			}
			p := at
			free, told := 0, false // words of no list, and whether "is" or a colon came last
			for n := 0; n < 9 && p < len(s); n++ {
				for p < len(s) && strings.IndexByte(" \t:=\"'`*(#", s[p]) >= 0 {
					told = told || s[p] == ':' || s[p] == '='
					p++
				}
				if p < len(s) && class[s[p]]&cDigit != 0 {
					break
				}
				e := p
				for e < len(s) && (class[s[e]]&(cUpper|cLower) != 0 || s[e] == '-' || s[e] == '\'' && e > p || s[e] >= 0x80) {
					e++
				}
				if e == p || e < len(s) && strings.IndexByte(" :=", s[e]) < 0 {
					p = len(s)
					break
				}
				told = e < len(s) && s[e] != ' ' || inList(" is was ist es est lautet be ", l[p:e])
				if !inList(" is was to for the be as of my your on now with set bob alice user account phone card door sim bank code number ist es est are changed following lautet é è era d'accès d'acces accès acces de di du secret confidentiel sécurité vérification verifica verificación acceso zum für une un la le el il und pin door gate alarm entry ", l[p:e]) {
					free++
				}
				p = e
			}
			if p >= len(s) || class[s[p]]&cDigit == 0 || (free > 0 || w[0] == 'c' && w[2] == 'm') && (!told || w == "code") {
				continue
			}
			e, num := p, 0
			for e < len(s) && (class[s[e]]&cDigit != 0 || (s[e] == ' ' || s[e] == '-') && e+1 < len(s) && class[s[e+1]]&cDigit != 0) {
				if class[s[e]]&cDigit != 0 {
					num++
				}
				e++
			}
			if e < len(s) && (s[e] == '#' || s[e] == '*') {
				e++
			}
			if num < 3 || num == 3 && w[0] != 'c' || num == 3 && w == "code" && !card || num > 12 || e < len(s) && (isAlnum(s[e]) || s[e] == '.' && e+1 < len(s) && isAlnum(s[e+1]) || s[e] == ':' || s[e] == '/' || s[e] == '_') {
				continue
			}
			sc.add(p, e, "password", num >= 6)
		}
	}
}

// cards takes payment card numbers: s[i:j] are the first digits.
func (sc *scanner) card(i, j int) int {
	s := sc.s
	if i > 0 && (isAlnum(s[i-1]) || strings.IndexByte("._-/", s[i-1]) >= 0 || i > 1 && s[i-1] == ' ' && class[s[i-2]]&cDigit != 0) {
		return 0
	}
	c0, c1 := s[i], s[i+1]
	if !(c0 == '4' || c0 == '5' && c1 >= '1' && c1 <= '5' || c0 == '2' && c1 >= '2' && c1 <= '7' || c0 == '6' || c0 == '3' && (c1 == '4' || c1 == '7' || c1 == '0' || c1 == '6' || c1 == '8' || c1 == '5')) {
		return 0
	}
	n, sum := 0, 0
	var d [20]byte
	e := i
	groups := 0
	for e < len(s) && n < 20 {
		if class[s[e]]&cDigit != 0 {
			d[n] = s[e] - '0'
			n++
			e++
			continue
		}
		if (s[e] == ' ' || s[e] == '-') && n < 16 && e+1 < len(s) && class[s[e+1]]&cDigit != 0 && (n%4 == 0 || n == 10) {
			groups++
			e++
			continue
		}
		break
	}
	if e < len(s) && (class[s[e]]&cIdent != 0 || s[e] == '.' && e+1 < len(s) && class[s[e+1]]&cDigit != 0) || !(n == 16 || n == 15 && c0 == '3' || n == 14 && c0 == '3') || groups != 0 && groups != 3 && groups != 2 ||
		groups > 0 && e+1 < len(s) && s[e] == ' ' && class[s[e+1]]&cDigit != 0 || groups == 0 && (n == 14 || len(s) > 1<<16) && !sc.near(i, "card") && !sc.near(i, "Card") {
		return 0
	}
	for k := 0; k < n; k++ {
		x := int(d[n-1-k])
		if k%2 == 1 {
			if x *= 2; x > 9 {
				x -= 9
			}
		}
		sum += x
	}
	if sum%10 != 0 || distinct(s[i:e]) < 2 {
		return 0
	}
	sc.add(i, e, "card-number", true)
	for p := e; p < len(s) && p-e < 4; p++ { // its security code right behind
		if class[s[p]]&cDigit != 0 {
			q := p
			for q < len(s) && class[s[q]]&cDigit != 0 {
				q++
			}
			if n := q - p; p > e && (n == 3 || n == 4) && (q == len(s) || class[s[q]]&cTok == 0) {
				sc.add(p, q, "card-number", false)
			}
			break
		}
		if s[p] != ',' && s[p] != ' ' {
			break
		}
	}
	return e
}

// grouped takes license keys and recovery codes: runs such as AB12C-3DE4F-5GH6J-7KL8M.
func (sc *scanner) grouped(i, j int) bool {
	s := sc.s
	r := s[i:j]
	groups, size, upper := 0, 0, true
	dig, let := 0, 0
	for a := 0; a <= len(r); {
		b := a
		for b < len(r) && r[b] != '-' {
			c := class[r[b]]
			if c&cAlnum == 0 {
				return false
			}
			if c&cDigit != 0 {
				dig++
			} else {
				let++
				upper = upper && c&cUpper != 0
			}
			b++
		}
		if groups > 0 && b-a != size {
			return false
		}
		size = b - a
		groups++
		a = b + 1
	}
	if size < 4 || size > 8 || groups < 2 || isUUID(r) || let == 0 || dig < 1 && groups < 4 || dig < 2 && ordinary(r) || len(sc.s) > 1<<16 && groups < 4 {
		return false
	}
	if groups == 3 && (size == 4 || size == 5 && dig >= 2) && upper && dig >= 1 && let >= 3 && len(sc.s) <= 1<<14 && !sc.isCode() && !ordinary(r) {
		sc.add(i, j, "license-key", true) // whatever the language around it
		return true
	}
	if groups >= 4 && upper && dig+let >= 16 && dig >= 2 && let >= 2 || groups >= 2 && (sc.near(i, "ecovery") || sc.near(i, "ackup code") || sc.near(i, "icense") || sc.near(i, "ctivation") || sc.near(i, "roduct key") || sc.near(i, "erial") || sc.near(i, "cratch code") || sc.near(i, "redeem") || sc.near(i, "Redeem") || sc.near(i, "oucher")) {
		sc.add(i, j, "license-key", true)
		return true
	}
	return false
}

// near reports whether w stands in the 200 characters before i.
func (sc *scanner) near(i int, w string) bool {
	return strings.Contains(sc.s[max(0, i-200):i], w)
}

// invented takes passphrases that announce themselves by their make, velvet-otter-91: two
// or more words that no program would join, and a number.
func (sc *scanner) invented() {
	s := sc.s
	for i := 0; i < len(s); {
		if class[s[i]]&cLower == 0 || i > 0 && (class[s[i-1]]&cTok != 0 || strings.IndexByte(".@$~\\%", s[i-1]) >= 0) {
			i++
			continue
		}
		j := i
		for j < len(s) && (class[s[j]]&(cLower|cDigit) != 0 || s[j] == '-' || s[j] == '_' || s[j] == '.') {
			j++
		}
		w := s[i:j]
		a := i
		i = max(j, i+1)
		if len(w) < 9 || len(w) > 60 || class[w[len(w)-1]]&cDigit == 0 && !strings.Contains(w, "-") || j < len(s) && (class[s[j]]&cTok != 0 || s[j] == '(' || s[j] == ':' || s[j] == '@' || s[j] == '=') {
			continue
		}
		words, nums, strange, bad := 0, 0, 0, false
		for _, p := range strings.FieldsFunc(w, func(r rune) bool { return r == '-' || r == '_' || r == '.' }) {
			switch c := classesIn(p); {
			case c&cDigit == 0:
				words++
				if !ordinaryPart(p) && len(p) >= 4 {
					strange++
				}
				bad = bad || len(p) < 3
			case c&cLower == 0:
				nums++
				bad = bad || len(p) > 4
			default:
				bad = true
			}
		}
		if !bad && words >= 2 && nums == 1 && strange == words {
			sc.add(a, j, "password", true)
		}
	}
}

// pairs takes X from "account is webmaster:X", "stats auth admin:X", "ops@example.com / X":
// a name and a password side by side in a text that speaks of an account.
func (sc *scanner) pairs(l string) {
	s := sc.s
	told := false
	for _, w := range [...]string{"account", "login", "log in", "sign in", "auth", "denied", "credential", "creds", "user", "ftp", "redenziali", "redenciales", "redenciais", "dentifiant", "ugangsdaten", "log into", "john", "hashcat", "crack", "hydra", "logg", "onnexion", "onexi", "anmeld", "nlogg", "ssh", "passw", " pw"} {
		told = told || sc.grams.has(w) && strings.Contains(l, w)
	}
	told = told || strings.Contains(l, "admin / ") || strings.Contains(l, "root / ") || strings.Contains(l, " / ") && strings.IndexByte(l, '@') > 0
	if !told && !(sc.field == fieldProse && (strings.Contains(s, " / ") || sc.grams.has("try ") || sc.grams.has("using "))) {
		return
	}
	account := told
	for i := 1; i+3 < len(s); i++ {
		c := s[i]
		if c == ' ' && s[i-1] != ' ' && isAlnum(s[i+1]) { // "router: admin x1y2" and "me@example.com x1y2" at the end of a line
			q := i
			for q > 0 && i-q < 60 && class[s[q-1]]&cBreak == 0 {
				q--
			}
			e := i + 1
			for e < len(s) && class[s[e]]&cBreak == 0 {
				e++
			}
			v := s[i+1 : e]
			if w := s[q:i]; (w == "admin" || w == "root" || strings.IndexByte(w, '@') > 0 && strings.IndexByte(w, '.') > 0 && isAlnum(w[0])) && (e == len(s) || s[e] == '\n' || s[e] == '\r') && len(v) >= 6 && classesIn(v)&cDigit != 0 && class[v[0]]&(cUpper|cLower) != 0 && strings.IndexAny(v, "/.:=()@") < 0 && !hexOnly(v) && !hashAlgo(v) && sc.field != fieldCommand {
				sc.add(i+1, e, "password", !ordinary(v))
				continue
			}
		}
		if c != ':' && c != '/' && !(c == ' ' && after(s, i, " and ") && sc.field != fieldCommand) {
			continue
		}
		a, p := i, i+1
		wide := false // blanks around the sign
		if c == ' ' {
			p = i + 5
			wide = true
		} else if s[i-1] == ' ' {
			if s[i+1] != ' ' {
				continue
			}
			a, p, wide = i-1, i+2, true
		} else if s[i+1] == ' ' || c == '/' && !(after(s, max(0, i-5), "admin") || after(s, max(0, i-4), "root") || sc.field == fieldProse && sc.near(i, " as ")) {
			continue
		}
		q := a
		for q > 0 && a-q < 60 && class[s[q-1]]&cBreak == 0 && strings.IndexByte("=(,;", s[q-1]) < 0 {
			q--
		}
		name := strings.Trim(s[q:a], "`*")
		mail := strings.IndexByte(name, '@') > 0 && strings.IndexByte(name, '.') > 0
		if len(name) < 2 || c == ' ' && !mail && !(sc.field == fieldProse && (after(s, max(0, q-6), "using ") || after(s, max(0, q-4), "use ") || after(s, max(0, q-5), "with ") || after(s, max(0, q-3), "as "))) || !mail && strings.IndexAny(name, "@./:\\$%<>[]{}()-+#|&?!") >= 0 && !(strings.Count(name, "-") == 1 && ordinary(name)) || classesIn(name)&(cUpper|cLower) == 0 {
			continue
		}
		before := lowerOf(s[max(0, q-70):q])
		if !mail {
			ok := c == ' '
			for _, w := range [...]string{"account", "login", "log in", "auth", "cred", "user", "admin", "sign in", "unauthorized", "denied", "ugangsd", "redenzia", "redencia", "dentifiant"} {
				k := strings.LastIndex(before, w)
				ok = ok || k >= 0 && (k == 0 || !isAlnum(before[k-1])) && (len(w) > 5 || k+len(w) == len(before) || !isAlnum(before[k+len(w)]) || before[k+len(w)] == 's' || w == "auth" || w == "cred")
			}
			if wide && c == '/' && (q > 0 && s[q-1] == '(' && e0(s, p) == ')' || sc.field == fieldProse && (q == 0 && strings.Contains(l, "admin") || strings.HasSuffix(before, "use ") && strings.Contains(l, "login"))) {
				ok, account = true, true // "the CRM (joan / x)"
			}
			tried := sc.field == fieldProse && c == ':' && (strings.HasSuffix(before, "try ") || strings.HasSuffix(before, "using ") || strings.HasSuffix(before, "with "))
			if tried {
				account = true
			}
			if !ok && !tried && account && !inList(" admin root administrator ", lowerOf(name)) {
				continue
			}
		}
		for p < len(s) && (isQuote(s[p]) || s[p] == '*') {
			p++
		}
		e := p
		for e < len(s) && class[s[e]]&cBreak == 0 && strings.IndexByte(",;)|", s[e]) < 0 {
			e++
		}
		v := strings.TrimRight(s[p:e], ".:*")
		if !account && !(wide && inList(" admin root administrator ", lowerOf(name))) && (!wide || classesIn(v)&^(cUpper|cLower|cTok|cHex|cIdent) == 0) {
			continue
		}
		if len(v) < 5 || !isAlnum(v[0]) || !wide && c == '/' && classesIn(v)&cDigit == 0 && sc.field != fieldProse || strings.IndexAny(v, "/\\=<>()") >= 0 || !sc.spoken(v, false, true, mail && wide) || classesIn(v)&(cUpper|cLower) == 0 || !wide && isPath(v) || strings.IndexByte(v, '.') > 0 && !strongPassword(v) && codeStrength(v) == 0 && !strangeWords(strings.ReplaceAll(v, ".", "-")) || strings.IndexByte(v, '@') > 0 && strings.IndexByte(v, '.') > 0 {
			continue
		}
		sc.add(p, p+len(v), "password", len(v) >= 6)
	}
}

// diceware takes a passphrase of joined words, correct-horse-battery-staple, where the
// text speaks of passwords or hashes.
func (sc *scanner) diceware(l string) {
	if !strings.Contains(l, "pass") && !strings.Contains(l, "hash") && !strings.Contains(l, "phrase") && !strings.Contains(l, "crack") {
		return
	}
	s := sc.s
	for i := 0; i < len(s); {
		if class[s[i]]&cIdent == 0 {
			i++
			continue
		}
		j, dash := i, 0
		for j < len(s) && (class[s[j]]&cLower != 0 || s[j] == '-') {
			if s[j] == '-' {
				dash++
			}
			j++
		}
		w := s[i:j]
		a := i
		for i = max(j, i+1); i < len(s) && class[s[i-1]]&cTok != 0 && class[s[i]]&cTok != 0; {
			i++
		}
		if dash < 2 || len(w) < 14 || a > 0 && strings.IndexByte("./@", s[a-1]) >= 0 || w[0] == '-' || j < len(s) && (class[s[j]]&cTok != 0 || strings.IndexByte("=(:", s[j]) >= 0 || s[j] == '.' && j+1 < len(s) && isAlnum(s[j+1])) {
			continue
		}
		strange, short := 0, false
		for _, p := range strings.Split(w, "-") {
			if len(p) >= 4 && !ordinaryPart(p) {
				strange++
			}
			short = short || len(p) < 3
		}
		if strange >= 2 && !short {
			sc.add(a, j, "password", true)
		}
	}
}

// opened takes X from "unlock it with X": what opens a thing is its password.
func (sc *scanner) opened(l string) {
	for _, w := range [...]string{"unlock ", "decrypt ", "unzip ", "sign in ", "log in "} {
		if !sc.grams.has(w) {
			continue
		}
		k := strings.Index(l, w)
		if k < 0 {
			continue
		}
		x := strings.Index(l[k:lineBreak(l, k)], " with ")
		if x < 0 {
			continue
		}
		p := k + x + 6
		if e := sc.saying(p); e > 0 && (strings.Count(sc.s[p:e], " ") > 1 || !ordinaryPart(sc.s[p:p+strings.IndexByte(sc.s[p:e], ' ')])) {
			sc.add(p, e, "password", true)
		}
	}
}

// e0 returns the byte after the word at p.
func e0(s string, p int) byte {
	for p < len(s) && class[s[p]]&cBreak == 0 && s[p] != ')' {
		p++
	}
	if p < len(s) {
		return s[p]
	}
	return 0
}
