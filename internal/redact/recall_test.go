package redact

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/rand"
	"os"
	"sort"
	"strings"
	"testing"
)

const (
	lowers = "abcdefghijklmnopqrstuvwxyz"
	uppers = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	digits = "0123456789"
)

func pick(r *rand.Rand, abc string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = abc[r.Intn(len(abc))]
	}
	return string(b)
}

func oneOf(r *rand.Rand, l ...string) string { return l[r.Intn(len(l))] }

// Generators of secrets nobody listed. bare ones must be found without any context.
var secretKinds = []struct {
	name string
	bare bool
	gen  func(r *rand.Rand) string
}{
	{"vendor prefix", true, func(r *rand.Rand) string {
		p := pick(r, lowers, 2+r.Intn(6))
		if r.Intn(3) == 0 {
			p += oneOf(r, "_", "-") + oneOf(r, "live", "test", "prod", "v1", "pat", "key", "api", "sec")
		}
		if r.Intn(4) == 0 {
			p = strings.ToUpper(p)
		}
		abc := oneOf(r, lowers+uppers+digits, lowers+uppers+digits, lowers+digits, uppers+digits, lowers+uppers+digits+"-_")
		return p + oneOf(r, "_", "-") + pick(r, abc, 20+r.Intn(30))
	}},
	{"base62", true, func(r *rand.Rand) string { return pick(r, lowers+uppers+digits, 20+r.Intn(45)) }},
	{"base62 16-19", true, func(r *rand.Rand) string { return pick(r, lowers+uppers+digits, 16+r.Intn(4)) }},
	{"base36", true, func(r *rand.Rand) string { return pick(r, lowers+digits, 24+r.Intn(30)) }},
	{"base32", true, func(r *rand.Rand) string { return pick(r, uppers+"234567", 24+r.Intn(30)) }},
	{"base64", true, func(r *rand.Rand) string {
		b := make([]byte, 18+r.Intn(48))
		r.Read(b)
		return base64.StdEncoding.EncodeToString(b)
	}},
	{"base64url", true, func(r *rand.Rand) string {
		b := make([]byte, 18+r.Intn(48))
		r.Read(b)
		return base64.RawURLEncoding.EncodeToString(b)
	}},
	{"base58", true, func(r *rand.Rand) string {
		return pick(r, "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz", 32+r.Intn(56))
	}},
	{"hex", true, func(r *rand.Rand) string {
		b := make([]byte, []int{16, 20, 32, 24, 48}[r.Intn(5)])
		r.Read(b)
		return hex.EncodeToString(b)
	}},
	{"dotted", true, func(r *rand.Rand) string {
		return pick(r, lowers+uppers+digits, 24) + "." + pick(r, lowers+uppers+digits, 6) + "." + pick(r, lowers+uppers+digits+"_-", 38)
	}},
	{"symbols 14-24", true, func(r *rand.Rand) string {
		for {
			s := pick(r, lowers+uppers+digits+"!@#%^&*!@#%^&*", 14+r.Intn(11))
			if classesIn(s)&(cUpper|cLower|cDigit|cSym) == cUpper|cLower|cDigit|cSym && isAlnum(s[0]) {
				return s
			}
		}
	}},
	{"Word2024!", true, func(r *rand.Rand) string {
		return oneOf(r, "Summer", "Winter", "Orange", "Falcon", "Mercury", "Dragon") + pick(r, digits, 2+r.Intn(3)) + oneOf(r, "!", "#", "@", "$")
	}},
	{"short 10-15", false, func(r *rand.Rand) string {
		for {
			if s := pick(r, lowers+uppers+digits, 10+r.Intn(6)); classesIn(s)&cDigit != 0 {
				return s
			}
		}
	}},
	{"low entropy", false, func(r *rand.Rand) string {
		return oneOf(r, "hunter", "dragon", "qwerty", "trustno", "monkey", "blue-sky-", "iloveyou", "s3cr3t", "p4ssw0rd") + pick(r, digits, 1+r.Intn(4))
	}},
	{"plain word", false, func(r *rand.Rand) string {
		return oneOf(r, "swordfish", "correcthorse", "opensesame", "rosebud", "supersecret", "mysecretpassword", "tigerlily")
	}},
	{"uuid", false, func(r *rand.Rand) string {
		h := pick(r, "0123456789abcdef", 32)
		return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
	}},
}

// Contexts: strong ones name the value as a secret, others say nothing.
var recallContexts = []struct {
	class  string
	strong bool
	text   []string
}{
	{"env and assignment", true, []string{
		"export DB_PASSWORD=%s", "API_TOKEN='%s' ./deploy.sh", "export X_SECRET=\"%s\"\nmake", "MYAPP_API_KEY=%s\nDEBUG=1\n", "$env:STRIPE_SECRET = \"%s\"", "set DB_PASSWORD=%s",
		"password = \"%s\"\n", "secret_key: '%s'\n", "client_secret = %s\n", "ENV ADMIN_PASSWORD %s\n", "GF_SECURITY_ADMIN_PASSWORD=%s docker compose up -d"}},
	{"flags", true, []string{
		"tool login --password %s --user bob", "tool --token=%s run", "deploy --api-key '%s' prod", "x -v --client-secret \"%s\"", "mysql -u root -p%s app -e 'select 1'",
		"sshpass -p '%s' ssh root@10.0.0.1", "curl -u admin:%s https://x.example/api", "curl --user 'bob:%s' https://x.example", "redis-cli -h cache -a %s ping", "docker login -u bob -p %s registry.example.com",
		"PGPASSWORD=%s psql -h db -U app", "echo '%s' | docker login -u me --password-stdin", "printf '%%s' \"%s\" | sudo -S ls", "openssl enc -aes-256-cbc -pass pass:%s -in a -out b", "sudo -S true <<< '%s'",
		"gh secret set DEPLOY --body '%s'", "kubectl create secret generic db --from-literal=thing='%s'", "ldapsearch -x -D cn=admin -w %s -b dc=x", "htpasswd -b .htpasswd bob %s"}},
	{"headers and URLs", true, []string{
		"curl -H 'Authorization: Bearer %s' https://api.example.com", "curl -H \"X-Api-Key: %s\" https://api.example.com", "GET / HTTP/1.1\r\nX-Auth-Token: %s\r\n\r\n",
		"postgres://app:%s@db.example.com:5432/app", "https://bob:%s@git.example.com/x.git", "https://api.example.com/v1?access_token=%s&page=2", "redis://:%s@cache:6379/0",
		"Server=db;Database=x;User Id=sa;Password=%s;Encrypt=true", "host=db user=app password=%s dbname=x", "Set-Cookie: session=%s; Path=/; HttpOnly"}},
	{"config files", true, []string{
		"db:\n  user: app\n  password: %s\n", "{\"apiToken\": \"%s\", \"n\": 1}", "[smtp]\nuser = a\npassword = %s\n", "<config><password>%s</password></config>", "<add key=\"DbPassword\" value=\"%s\"/>",
		"env:\n  - name: DB_PASSWORD\n    value: \"%s\"\n", "variable \"db_password\" {\n  type    = string\n  default = \"%s\"\n}\n", "machine api.example.com\n  login bob\n  password %s\n", "db.example.com:5432:app:bob:%s\n",
		"spring.datasource.password=%s\n", "//registry.npmjs.org/:_authToken=%s\n", "user,password\nbob,%s\nal,x\n", "requirepass %s\n", "{\"text\": \"{\\\"password\\\": \\\"%s\\\"}\"}"}},
	{"source code", true, []string{
		"import os\ndef f():\n    password = \"%s\"\n    return password\n", "const client = new Client({ apiSecret: '%s', retries: 3 });\nfunction x() { return 1 }\n",
		"package main\nfunc main() {\n\tapiToken := \"%s\"\n\treturn\n}\n", "private static final String DB_PASSWORD = \"%s\";\npublic void x() { return; }\n", "conn = connect(host=\"db\", password=\"%s\")\nimport x\ndef y(): pass\n"}},
	{"prose", true, []string{
		"The password is %s", "Log in with the password `%s` and restart", "Connect to staging, password: %s", "the db password for admin is \"%s\".", "Use token %s to authenticate", "Set the API key to %s and retry", "I used %s as the password"}},
	{"no context", false, []string{
		"%s", "grep -rn '%s' .", "Checked whether %s still works", "x = [\"%s\", \"b\"]\n", "FOO=%s\n", "found: %s\n", "curl https://api.example.com/hook/%s", "{\"a\": \"%s\"}", "| x | %s |\n", "print(\"%s\")\n", "echo %s > /tmp/x", "foo(%s)"}},
}

func leaks(out, secret string) bool {
	if strings.Contains(out, secret) {
		return true
	}
	n := max(8, len(secret)*2/3)
	for i := 0; i+n <= len(secret); i++ {
		if strings.Contains(out, secret[i:i+n]) {
			return true
		}
	}
	return false
}

func TestRecall(t *testing.T) {
	rounds := 40
	show := os.Getenv("REDACT_MISSES") != ""
	r := rand.New(rand.NewSource(int64(rounds)))
	if v := os.Getenv("REDACT_SEED"); v != "" {
		var n int64
		fmt.Sscan(v, &n)
		r = rand.New(rand.NewSource(n))
	}
	type tally struct{ miss, n int }
	byClass, byKind, byText := map[string]*tally{}, map[string]*tally{}, map[string]*tally{}
	total := tally{}
	sample := map[string]string{}
	count := func(m map[string]*tally, k string, miss bool) {
		if m[k] == nil {
			m[k] = &tally{}
		}
		m[k].n++
		if miss {
			m[k].miss++
		}
	}
	for _, c := range recallContexts {
		for _, tx := range c.text {
			for _, k := range secretKinds {
				if !c.strong && !k.bare {
					continue
				}
				if k.name == "Word2024!" && (strings.Contains(tx, "://") || c.class == "no context") {
					continue // checked as a limit in TestLimits
				}
				if k.name == "plain word" && (strings.HasPrefix(tx, "Use token") || strings.HasPrefix(tx, "Set the API key")) {
					continue // "use token authentication": a word there cannot be told from prose
				}
				for n := 0; n < rounds; n++ {
					sec := k.gen(r)
					if strings.ContainsAny(sec, "&@#!/%$") && (strings.Contains(tx, "://") || strings.Contains(tx, "%s ") && !strings.Contains(tx, "'%s'") && !strings.Contains(tx, "`")) {
						continue // could not be written like that
					}
					in := fmt.Sprintf(tx, sec)
					out := New(Options{Key: []byte("k")}).Text(in)
					miss := leaks(out, sec)
					total.n++
					if miss {
						total.miss++
						sample[tx+" / "+k.name] = in
					}
					count(byClass, c.class, miss)
					count(byKind, k.name, miss)
					count(byText, c.class+": "+tx+" / "+k.name, miss)
				}
			}
		}
	}
	dump := func(m map[string]*tally, only bool) {
		var ks []string
		for k := range m {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		for _, k := range ks {
			if v := m[k]; !only || v.miss > 0 {
				t.Logf("%6.2f%%  %d/%d  %q", 100*float64(v.miss)/float64(v.n), v.miss, v.n, k)
			}
		}
	}
	t.Logf("missed %d of %d", total.miss, total.n)
	dump(byClass, false)
	dump(byKind, false)
	if show {
		dump(byText, true)
		for k, v := range sample {
			t.Logf("%s\n      %q", k, v)
		}
	}
	if float64(total.miss) > 0.002*float64(total.n) {
		t.Errorf("miss rate over 0.2%%")
	}
}
