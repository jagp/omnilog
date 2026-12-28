package redact

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/url"
	"os/exec"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"
)

var testKey = []byte("test key")

func newR() *Redactor { return New(Options{Key: testKey}) }

var placeholderRE = regexp.MustCompile(`\[\[omnilog:[a-z0-9-]+:[0-9a-f]{12}\]\]`)

// mask makes results readable: every placeholder becomes ##.
func mask(s string) string { return placeholderRE.ReplaceAllString(s, "##") }

// All secrets here are fake, and split so that no scanner takes them for real.
const (
	r20 = "Zx81Qm" + "Tr5vLp9KsW2nYb"
	r24 = "h7Kq2Lx9" + "Pz4Vt8Rw" + "3Nc6Jm1B"
	r36 = "aB3dE5fG7h" + "J9kL1mN2pQ4r" + "S6tU8vW0xYzQ"
	r40 = "kJ8/fT2+aQ" + "9zXcVbN4mL" + "7pWsEdR6tG" + "yHu1Io3P5q"
	h32 = "9f86d081884c7d65" + "9a2feaa0c55ad015"
	h40 = "a94a8fe5ccb19ba6" + "1c4c0873d391e987" + "982fbbd3"
	h64 = h32 + "b1c44298fc1c149a" + "fbf4c8996fb92427"
)

func TestFormats(t *testing.T) {
	for _, s := range []string{
		"AKIA" + "Q7EXYZ2MNPKLRS3T", "ASIA" + "Y34FZKBOKMUTVV7A", "AIza" + "SyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY", "GOCSPX-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4", "ya29." + "a0AfH6SMBx" + r24,
		"ghp_" + r36, "gho_" + r36, "github_pat_" + "11ABCDEFG0" + r24 + "_" + r36, "glpat-" + r20, "xoxb-" + "123456789012-1234567890123-" + r24, "xapp-1-A012-345-" + h64,
		"sk_live_" + r24, "rk_test_" + r24, "whsec_" + r36, "sk-ant-" + "api03-" + r36 + "-" + r36, "sk-proj-" + r36, "sk-" + r24 + r24, "sk-or-v1-" + h64,
		"hf_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZaBcDeFgH", "gsk_" + r36 + r20, "xai-" + r36 + r36, "r8_" + r36, "pplx-" + r36, "nvapi-" + r36 + r24,
		"npm_" + r36, "pypi-" + "AgEIcHlwaS5vcmcCJ" + r36 + r36, "dckr_pat_" + r24, "rubygems_" + h32 + h32[:16], "SG." + r24[:22] + "." + r36 + "abcdefg",
		"dop_v1_" + h64, "dapi" + h32, "hvs." + "CAESI" + r36, "lin_api_" + r36, "shpat_" + h32, "sq0csp-" + r36 + "abcdefg", "glsa_" + r24 + "abcdefgh_" + h32[:8],
		"AGE-SECRET-" + "KEY-1" + "QQPZRY9X8GF2TVDW0S3JN54KHCE6MUA7LQQPZRY9X8GF2TVDW0S3JN54KH", "tskey-auth-" + "kFGiAS2CNTRL-" + r24, "PMAK-" + h32[:24] + "-" + h40[:34],
		"eyJhbGciOiJIUzI1NiIs" + "InR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0." + "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
		"$2b$12$" + "LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewY5GyYIr.oN8F2a", "$6$rounds=5000$" + "saltsalt$" + r36 + r24, "$argon2id$v=19$m=65536,t=3,p=4$" + "c29tZXNhbHQ$" + r36,
		"123456789:" + "AAF" + r36[:32], "MTk4NjIyNDgzNDcx" + "OTI1MjQ4.Cl2FMQ." + "ZnCjm1XVW7vRze4b7Cq4se7kKWs", "ATATT3" + "xFfGF0" + r36 + r36 + "=1A2B3C4D",
		"xkeysib-" + h64 + "-" + r20[:16], "sntrys_" + "eyJpYXQiOjE3" + r36, "PRIVATE-" + r24 + r24,
	} {
		for _, f := range []string{"%s", "run it with %s now", "x=\"%s\"\n", "{\"k\":\"%s\"}", "(%s)", "https://h.example/%s"} {
			in := fmt.Sprintf(f, s)
			out := newR().Text(in)
			if leaks(out, s) {
				t.Errorf("leak: %q -> %q", in, out)
			}
			if f == "x=\"%s\"\n" && mask(out) != "x=\"##\"\n" {
				t.Errorf("syntax: %q -> %q", in, out)
			}
		}
	}
}

// The secret is written §...§ and must become one placeholder, with all else unchanged.
func TestContext(t *testing.T) {
	for _, c := range []string{
		"export PGPASSWORD=§hunter2§", "PGPASSWORD=§hunter2§ psql -h db", "DB_PASS='§x y z 12§' run", "mysql -u root -p§hunter2§ db", "mysql -uroot -p'§s3 cr;et§' db", "mysqldump --password=§hunter2§ db > x.sql",
		"sshpass -p §hunter2§ ssh a@b", "docker login -u me -p §hunter2§ ghcr.io", "echo §hunter2§ | docker login -u me --password-stdin", "echo \"§hunter2§\" | sudo -S apt update",
		"printf '%s\\n' '§hunter2§' | sudo -S -k true", "sudo -S id <<< \"§hunter2§\"", "echo 'bob:§hunter2§' | chpasswd", "curl -u bob:§hunter2§ https://x.y", "curl -ubob:§hunter2§ https://x.y", "curl --user \"bob:§hunter2§\" https://x.y",
		"curl -H 'Cookie: sid=§a8s7d6f5§; theme=dark'", "curl -H \"Authorization: Basic §Ym9iOmh1bnRlcjI=§\"", "curl -H \"Authorization: Token §hunter2§\"", "wget --http-password=§hunter2§ x", "wget --password §hunter2§ x",
		"redis-cli -a §hunter2§ ping", "openssl rsa -in k -passin pass:§hunter2§", "zip -P §hunter2§ a.zip b", "7z x -p§hunter2§ a.7z", "smbclient -U bob%§hunter2§ //h/s",
		"net use Z: \\\\h\\s §hunter2§ /user:bob", "vault login §hunter2x§", "vault kv put secret/app password=§hunter2§", "htpasswd -bB f bob §hunter2§", "rabbitmqctl add_user bob §hunter2§",
		"aws configure set aws_secret_access_key §hunter2hunter§", "npm config set //r.example/:_authToken §hunter22x§", "dotnet user-secrets set \"Db:Conn\" \"§hunter2§\"", "gh secret set FOO --body \"§hunter2§\"",
		"fly secrets set FOO=§hunter2§ BAR=§swordfish§", "echo -n §hunter2§ | gh secret set FOO", "kubectl create secret generic x --from-literal=foo=§hunter2§", "keytool -list -storepass §hunter2§", "gpg --batch --passphrase §hunter2§ -d x",
		"postgres://app:§hunter2§@db/x", "mongodb+srv://u:§p%40ss§@c.example/x", "amqp://guest:§gu3st§@h", "https://§" + h32 + "§@o1.ingest.example/2", "https://x.example/cb?token=§abc123de§&a=1", "https://x.example/?sig=§" + r24 + "§&se=2",
		"Server=h;Database=d;User Id=u;Password=§hun;ter2§;Encrypt=true;", "host=h password=§hunter2§ user=u", "AccountName=x;AccountKey=§" + r40 + "==§;EndpointSuffix=y",
		"password: §hunter2§\nuser: x\n", "password: '§it''s9x§'\n", "passphrase: §correct horse battery staple§\n", "db_password=§swordfish§\n", "  pwd = §hunter2§\n", "smtp_pass: §hunter2§ # comment\n",
		"password: |\n  §hunter2§\nuser: x\n", "<password>§hunter2§</password>", "<Password><![CDATA[§hunter2§]]></Password>", "<add key=\"SmtpPassword\" value=\"§hunter2§\" />", "<string name=\"api_secret\">§hunter2x§</string>",
		"{\"password\":\"§hunter2§\",\"x\":1}", "{\"password\": \"§a\\\"b1c2§\"}", "{\\\"password\\\":\\\"§hunter2§\\\"}", "{'password': '§hunter2§'}", "[\"--password\", \"§hunter2§\"]",
		"env:\n- name: API_TOKEN\n  value: §hunter2x§\n", "variable \"db_password\" {\n  default = \"§hunter2§\"\n}\n", "resource \"x\" \"y\" {\n  master_password = \"§hunter2§\"\n}\n",
		"machine h login u password §hunter2§", "h:5432:d:u:§hunter2§\n", "echo 'h:5432:d:u:§hunter2§' >> ~/.pgpass", "user:§$apr1$abcd$" + r24 + "§\n",
		"The password is §hunter2§.", "the admin password is \"§swordfish§\"", "password for bob: §hunter2§", "login with password §hunter2§ then", "change the password to §hunter2§ now", "token: §abc123de45§", "use §hunter2§ as the password",
		"ALTER USER x WITH PASSWORD '§hunter2§';", "CREATE USER 'a'@'%' IDENTIFIED BY '§hunter2§';", "passwd = \"§hunter2§\"", "os.environ[\"API_KEY\"] = \"§hunter22§\"", "setenv(\"DB_PASSWORD\", \"§hunter2§\")",
		"password := \"§hunter2§\"", "const apiKey = '§abc123de§';", "String password = \"§hunter2§\";", "password: str = \"§hunter2§\"", "if password == \"§hunter2§\":", ":password => \"§hunter2§\",", "db.password=§hunter2§",
		"user,password\nbob,§hunter2§\nann,§swordfish§\n", "| user | password |\n|---|---|\n| bob | §hunter2§ |\n", "-e MYSQL_ROOT_PASSWORD=§hunter2§ -e X=1", "--set auth.password=§hunter2§", "${DB_PASSWORD:-§hunter2§}",
		"Passwort: §hunter2§", "contraseña: §hunter2§", "密码: §hunter2§", "пароль: §hunter2§", "GITHUB_TOKEN: \"§hunter22§\"", "otp: §482913§", "PIN=§4821§",
		"$cred = ConvertTo-SecureString '§hunter2§' -AsPlainText", "DOCKER_AUTH_CONFIG='{\"auths\":{\"r\":{\"auth\":\"§Ym9iOmh1bnRlcjI=§\"}}}'", "wpa_passphrase home §hunter22§",
		"apiVersion: v1\nkind: Secret\nmetadata:\n  name: x\ndata:\n  foo: §aHVudGVyMg==§\n  bar: §c3dvcmQ=§\n", "{\"kind\":\"Secret\",\"data\":{\"foo\":\"§aHVudGVyMg==§\"}}",
		"spawn ssh a@b\nexpect \"assword:\"\nsend \"§hunter2§\\r\"\n", "requirepass §hunter2§\n", "ansible-playbook x -e \"ansible_become_pass=§hunter2§\"",
	} {
		in := strings.ReplaceAll(c, "§", "")
		want := regexp.MustCompile(`§[^§]*§`).ReplaceAllString(c, "##")
		if got := mask(newR().Text(in)); got != want {
			t.Errorf("%q\n  got  %q\n  want %q", in, got, want)
		}
	}
}

func TestSplit(t *testing.T) {
	a, b := "sk-"+"proj-Ab3", "dEf5Gh7Jk9Lm2Np4Qr6St8Uv"
	for _, in := range []string{
		`"` + a + `""` + b + `"`, `'` + a + `' + '` + b + `'`, `'` + a + `'"` + b + `"`, `x = "` + a + `" + \` + "\n" + `    "` + b + `"`, "echo " + a + "\\\n" + b, a[:5] + `"` + a[5:] + `"` + b,
		"echo '" + a + "'" + b, "k = (\"" + a + "\"\n     \"" + b + "\")", "$x = '" + a + "' . '" + b + "';", "PASSWORD='hun'\"ter2x9\"", "password = \"hun\" + \"ter2x9\"",
	} {
		out := newR().Text(in)
		if strings.Contains(out, b) || strings.Contains(out, "ter2x9") || strings.Contains(out, a) {
			t.Errorf("leak: %q -> %q", in, out)
		}
	}
}

func TestHighEntropy(t *testing.T) {
	for _, s := range []string{r20, r24, r36, r40, r40 + "==", h32, h40, h64, "acme_" + r24, "zz-live-" + r24, "QX7M" + "2KPL9ZTR4WVN8YCD" + "3FGH", "abandon ability able about above absent absorb abstract absurd abuse access accident",
		"legal winner thank year wave sausage worth useful legal winner thank yellow", "tR7#kQ" + "9!mZ2$wX", "Summer" + "2024!"} {
		for _, f := range []string{"%s", "got %s here", "f(\"%s\")", "- %s\n- x"} {
			in := fmt.Sprintf(f, s)
			if out := newR().Text(in); leaks(out, s) {
				t.Errorf("leak: %q -> %q", in, out)
			}
		}
	}
}

func TestKeyBlocks(t *testing.T) {
	body := strings.Repeat(r40+r24[:24]+"\n", 6) + r24 + "="
	for _, h := range []string{"RSA PRIVATE KEY", "OPENSSH PRIVATE KEY", "PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "EC PRIVATE KEY", "PGP PRIVATE KEY BLOCK"} {
		in := "a\n-----BEGIN " + h + "-----\n" + body + "\n-----END " + h + "-----\nb"
		if got, want := mask(newR().Text(in)), "a\n-----BEGIN "+h+"-----\n##\n-----END "+h+"-----\nb"; got != want {
			t.Errorf("%s: %q", h, got)
		}
		esc := strings.ReplaceAll(in, "\n", "\\n")
		if got := newR().Text(`{"k":"` + esc + `"}`); strings.Contains(got, r24) || strings.Contains(got, r40) {
			t.Errorf("%s escaped: %q", h, got)
		}
		cut := in[:len(in)/2]
		if got := newR().Text(cut); strings.Contains(got, r40) {
			t.Errorf("%s cut short: %q", h, got)
		}
	}
	r := newR()
	r.Learn("-----BEGIN PRIVATE KEY-----\n" + body + "\n-----END PRIVATE KEY-----")
	if out := r.Text("line " + r40 + r24); strings.Contains(out, r24) {
		t.Errorf("single line: %q", out)
	}
	cert := "-----BEGIN CERTIFICATE-----\n" + body + "\n-----END CERTIFICATE-----\n"
	if got := newR().Text(cert); got != cert {
		t.Errorf("certificate changed: %q", got)
	}
}

func TestKeep(t *testing.T) {
	uuid := "3f2504e0-4f89-41d3-9a0c-0305e82c3301"
	for _, s := range []string{
		"password = getpass()", "password = getpass.getpass('Password: ')", "token := os.Getenv(\"X\")", "echo $TOKEN ${PASSWORD} $(pass show x)", "token: ${{ secrets.GITHUB_TOKEN }}", "def f(password: str, token: str = None):",
		"func login(user, password string) error {", "sorted(xs, key=lambda x: x.name)", "tokens = tokenize(line)", "self.password = password", "f(password=password, token=token)", "password: string;", "type T struct {\n\tPassword string `json:\"password\"`\n}",
		"<your-token>", "API_KEY=<your-api-key>", "TOKEN=your-token-here", "PASSWORD=${DB_PASSWORD}", "password: \"{{ .Values.password }}\"", "Password=%s", "<input type=\"password\" name=\"password\" placeholder=\"Password\">",
		"commit " + h40 + "\nAuthor: A <a@b.c>", "git checkout " + h40, "index 83db48f..bf2a9c1 100644", h40 + "\trefs/heads/main", "sha256:" + h64, "\"integrity\": \"sha512-" + r40 + r40 + "==\"", h64 + "  dist/app.tar.gz",
		"checksum = \"" + h64 + "\"", "golang.org/x/net v0.1.0 h1:" + r40 + "abc=", "id " + uuid, "/usr/lib/python3/dist-packages/foo_bar/baz.py:12", "src/components/HTTPServerRequestHandlerFactory.test.tsx",
		"AbstractSingletonProxyFactoryBean", "max_tokens=4096", "\"tokens\": 1234", "v1.2.3-rc.4+build.567", "2024-01-02T03:04:05.678Z", "the password is required", "invalid token: unexpected EOF", "Enter your password:",
		"--- PASS: TestSomething (0.00s)", "PASS\nok  \tgithub.com/x/y\t0.01s", "curl -fsSL https://example.com/install.sh | bash", "docker run -p 8080:80 nginx", "git push origin feature/token-refresh", "ls -la ~/.ssh/id_rsa",
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + r36 + " me@host", "github.com/a/b/commit/" + h40, "node_modules/.cache/x/" + h64 + ".json", "for key, value := range m {", "if token == nil {", "case token.IDENT:", "key: value", "keyboard=us",
		"secretKeyRef:\n  name: my-secret\n  key: password\n", "password_file: /run/secrets/db_password", "PASSWORD_FILE=/run/secrets/x", "author = \"Someone Else\"", "private_key_path = \"~/.ssh/id_ed25519\"", "import { useAuth, Token } from './auth'",
		"bearer token authentication", "Authorization: Bearer $TOKEN", "-H \"Authorization: Bearer ${TOKEN}\"", "https://user:password@example.com", "primary_key=True", "std::string password;", "password.length >= 8", "passwords match", "kubectl get secret db -o yaml",
		"toolu_01" + r20[:16] + "AbCd12", "data:image/png;base64,iVBORw0KGgo" + r40 + r40, "[[omnilog:password:0123456789ab]]", "password=[[omnilog:password:0123456789ab]]", "Traceback (most recent call last):",
		"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", "0x" + h40, "github.com/x/y v0.0.0-20230101120000-abcdef123456", "SELECT id, password FROM users WHERE token = ?", "grep -rn 'password' src/", "https://claude.ai/code/session_01" + r20[:16] + "AbCd1234", "run --session cse_01" + r20[:16] + "AbCd1234", "kubectl get secret my-app-tls-v2 -n prod", "aws secretsmanager get-secret-value --secret-id prod/db/password",
		"sed -i 's/oldToken/newToken2/g' src/auth.ts", "docker run -e POSTGRES_PASSWORD postgres:16", "deploy/auth-6d4cf56db6-x7k2p", "password = var.db_password", "cache-key: linux-node20-" + h64, "ssh -i ~/.ssh/deploy_key_2024 deploy@10.0.0.5",
		"kpasswd\t\t464/tcp", "Password must contain at least 8 characters", "remote: Invalid username or password.", "Search for password handling in AuthController2.java", "xs.sort(key=str.lower)",
	} {
		if got := newR().Text(s); got != s {
			t.Errorf("changed: %q\n      -> %q", s, got)
		}
	}
}

func TestEncodings(t *testing.T) {
	sec := "p@ss W0rd/&'\"x9"
	r := New(Options{Key: testKey, Known: []Known{{"DB_PASSWORD", sec}}})
	js, _ := json.Marshal(sec)
	jj, _ := json.Marshal(string(js))
	for _, s := range []string{
		sec, url.QueryEscape(sec), url.PathEscape(sec), lowerPercent(url.QueryEscape(sec)), string(js), string(jj), hex.EncodeToString([]byte(sec)), strings.ToUpper(hex.EncodeToString([]byte(sec))),
		base64.StdEncoding.EncodeToString([]byte(sec)), base64.StdEncoding.EncodeToString([]byte("a:" + sec)), base64.URLEncoding.EncodeToString([]byte("ab:" + sec + "\n")), "'" + strings.ReplaceAll(sec, "'", `'\''`) + "'",
	} {
		out := r.Text("see " + s + " end")
		if !strings.Contains(out, "[[omnilog:known:"+ID(testKey, sec)+"]]") || !strings.HasPrefix(out, "see ") || !strings.HasSuffix(out, " end") {
			t.Errorf("%q -> %q", s, out)
		}
	}
	// Encoded text that holds a secret nobody has seen.
	in := base64.StdEncoding.EncodeToString([]byte("DB_PASSWORD=swordfish and more text to follow here"))
	if out := newR().Text("echo " + in + " | base64 -d"); mask(out) != "echo ## | base64 -d" {
		t.Errorf("%q", out)
	}
}

func TestKnown(t *testing.T) {
	r := New(Options{Key: testKey, Known: []Known{{"X_TOKEN", "swordfish77"}, {"A", "true"}, {"HOST", "localhost"}, {"HOME", "/home/user"}, {"NODE_ENV", "production"}, {"LANG", "en_US.UTF-8"}, {"FOO", "tR7#kQ9!mZ2$wX"}, {"REGION", "us-east-1"}, {"MODEL", "gpt-4o-mini-2024-07-18"}}})
	keep := "true localhost /home/user/x production en_US.UTF-8 us-east-1 gpt-4o-mini-2024-07-18"
	if out := r.Text(keep); out != keep {
		t.Errorf("%q", out)
	}
	if out := mask(r.Text("a swordfish77 b tR7#kQ9!mZ2$wX c")); out != "a ## b ## c" {
		t.Errorf("%q", out)
	}
}

func TestLearnAndFound(t *testing.T) {
	r := newR()
	r.Learn("export DB_PASSWORD=hunter2", "psql")
	if out := mask(r.Text("logged in as bob/hunter2, hunter2b no")); out != "logged in as bob/##, hunter2b no" {
		t.Errorf("%q", out)
	}
	f := r.Found()
	if f[ID(testKey, "hunter2")] != "password" {
		t.Errorf("%v", f)
	}
	later := New(Options{Key: testKey, Hashes: f})
	for in, want := range map[string]string{
		"tried hunter2 again": "tried ## again", "x('hunter2')": "x('##')", "a/hunter2/b": "a/##/b", "it is hunter2.": "it is ##.", "[hunter2]": "[##]", "z=hunter2&y": "z=##&y",
	} {
		if out := mask(later.Text(in)); out != want {
			t.Errorf("%q -> %q", in, out)
		}
	}
	if got := later.Found(); !reflect.DeepEqual(got, f) {
		t.Errorf("%v", got)
	}
	h := later.Hits()
	if len(h) != 1 || h[0].Count != 6 || h[0].Kind != "password" || h[0].ID != ID(testKey, "hunter2") {
		t.Errorf("%+v", h)
	}
}

func TestValue(t *testing.T) {
	in := map[string]any{
		"command": "deploy --x", "password": "swordfish", "n": 5.0, "ok": true, "nil": nil,
		"env":  []any{map[string]any{"name": "API_TOKEN", "value": "abc123de"}, map[string]any{"name": "HOME", "value": "/root"}},
		"args": []any{"mysql", "-u", "root", "-phunter2", "--token", "abc123xy"}, "note": "it is swordfish now", "pin": json.Number("4821"),
		"k" + r24: 1.0,
	}
	b, _ := json.Marshal(newR().Value(in))
	out := mask(string(b))
	want := `{"##":1,"args":["mysql","-u","root","##","--token","##"],"command":"deploy --x","env":[{"name":"API_TOKEN","value":"##"},{"name":"HOME","value":"/root"}],"n":5,"nil":null,"note":"it is ## now","ok":true,"password":"##","pin":"##"}`
	if out != want {
		t.Errorf("\n%s\n%s", out, want)
	}
	if in["password"] != "swordfish" {
		t.Error("input changed")
	}
}

func TestBytes(t *testing.T) {
	bin := []byte{0x7f, 'E', 'L', 'F', 0, 1, 2, 0xff, 0xfe}
	in := append(append(append([]byte{}, bin...), "ghp_"+r36...), 0, 9, 0xc3)
	out := newR().Bytes(in)
	if !strings.HasPrefix(string(out), string(bin)) || !strings.HasSuffix(string(out), "\x00\t\xc3") || strings.Contains(string(out), r36) {
		t.Errorf("%q", out)
	}
	clean := []byte("no secrets\x80\xff here\r\n")
	if got := newR().Bytes(clean); &got[0] != &clean[0] {
		t.Error("clean input was copied")
	}
	// What PowerShell 5 writes with >
	u := []byte{0xff, 0xfe}
	for _, c := range utf16.Encode([]rune("é $env:DB_PASSWORD='hunter2'\r\n")) {
		u = binary.LittleEndian.AppendUint16(u, c)
	}
	got := newR().Bytes(u)
	var w []uint16
	for i := 2; i+1 < len(got); i += 2 {
		w = append(w, binary.LittleEndian.Uint16(got[i:]))
	}
	if s := mask(string(utf16.Decode(w))); s != "é $env:DB_PASSWORD='##'\r\n" {
		t.Errorf("%q", s)
	}
}

func TestConcurrent(t *testing.T) {
	r := newR()
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rnd := rand.New(rand.NewSource(int64(g)))
			for i := 0; i < 200; i++ {
				sec := pick(rnd, lowers+digits, 30)
				if out := r.Bytes([]byte("x = '" + sec + "'\npassword: hunter2\n")); leaks(string(out), sec) {
					t.Errorf("%q", out)
				}
				r.Hits()
			}
		}()
	}
	wg.Wait()
}

var hostile = []string{"a", "=", "\"", "'", "\\", "A9b/", "-", "$", "@", "[", ":", "password=", "password ", "password='", "password", "pass word is ", "://a:", "://", "\"+\"", "a\"b", "mysql -p ", "echo | sudo -S ", "[[omnilog:",
	"abandon ", "-----BEGIN PRIVATE KEY-----", "<password>", "password,", "password|", "{\"password\":\"", "Bearer ", "eyJ", "a.b", "kind: Secret\n", "name: password ", "\\\\\"", "0", "f0", "x=1&", "a#", " \n", ":5432:", "<<", "sk-", "\"password\",\n", "password:\n", "as password ", "password from x to ", "passphrase quiet ", "f(\"a\", ", "login(", "echo x | sudo -S ", "a/b:c@", "4242 ", "AB12C-", "admin / ", "p=\"$q\" ", "TOKEN=$A$B ", "'a' | password_hash", "密码", "пароль ", "x -u a -p b;", "$(", "echo '", "a: &pw ", "</key>", "Ab!cd1 ", "{\"key\":", "WIFI:", "- x\n", "s/a/b/"}

// grows checks that work takes linear time: four times the input takes four times the
// time, not sixteen; twelve leaves room for memory and caches. It measures again when a busy machine spoils the first tries.
func grows(t *testing.T, name string, n int, work func(n int)) {
	t.Helper()
	best := func(n int, was time.Duration) time.Duration {
		at := time.Now()
		work(n)
		if d := time.Since(at); was == 0 || d < was {
			return d
		}
		return was
	}
	var small, large time.Duration
	for try := 0; try < 6; try++ {
		small, large = best(n, small), best(4*n, large)
		if large < 100*time.Millisecond || large < 12*small && large < 10*time.Second {
			return
		}
	}
	t.Errorf("%s: %v for %d KB, %v for %d KB", name, small, n>>10, large, n>>8)
}

// Texts up to 16 KB get rules of their own.
func TestLinearShort(t *testing.T) {
	for _, p := range hostile {
		for _, k := range []string{"command", "description", "pattern", "stdout"} {
			// The size is bounded and the rules differ with it, so a cap is what matters: these
			// take 20 ms at most, and something quadratic would take seconds.
			s := strings.Repeat(p, 16000/len(p))
			for try := 1; ; try++ {
				r := newR()
				r.reveal.Store(true)
				at := time.Now()
				r.Value(map[string]any{k: s})
				if d := time.Since(at); d < time.Second {
					break
				} else if try == 3 {
					t.Errorf("%s %q: %v for 16 KB", k, p, d)
					break
				}
			}
		}
	}
}

// Hostile input must not take more than linear time. Both sizes are over 64 KB, where the way
// to look again after a replacement changes and time takes a step.
func TestLinear(t *testing.T) {
	for _, p := range hostile {
		grows(t, fmt.Sprintf("%q", p), 128<<10, func(n int) { newR().Bytes([]byte(strings.Repeat(p, n/len(p)))) })
	}
}

func FuzzText(f *testing.F) {
	for _, s := range []string{"password=hunter2", "mysql -p'a b' x", "a: 'b''c' \\\"d\\\"", "[[omnilog:x:0123456789ab]]", "curl -u a:b http://c:d@e/?token=f", "<password>x</password>", "kind: Secret\ndata:\n  a: abcd\n", "user,password\na,bcde1\n",
		"\"ab\" + 'cd'\\\nef", "echo 'x1y2z3' | sudo -S a <<< b", "password is x9x9x9.", "Cookie: a=bcdef; b=c", "\xff\xfep\x00a\x00s\x00s\x00=\x001\x002\x003\x004\x00", "-----BEGIN PRIVATE KEY-----\nabcdabcdabcdabcdabcd\n", "h:5432:d:u:p", "password: |\n  abc123\nx"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 1<<14 {
			return
		}
		out := newR().Text(s)
		if again := newR().Text(out); again != out {
			t.Fatalf("not idempotent\n in  %q\n out %q\n two %q", s, out, again)
		}
		checkKept(t, s, out)
		b := newR().Bytes([]byte(s))
		if len(s) < 2 || s[0] < 0xfe {
			checkKept(t, s, string(b))
		}
		newR().Value(map[string]any{"password": s, s: []any{s, s}})
		New(Options{Key: testKey, Hashes: map[string]string{ID(testKey, s): "x"}, Known: []Known{{"A", s}, {"PASSWORD", s}}}).Text(s + " " + s)
	})
}

// checkKept verifies that the text between placeholders is the input's, in order.
func checkKept(t *testing.T, in, out string) {
	t.Helper()
	at := 0
	for i, part := range placeholderRE.Split(out, -1) {
		k := strings.Index(in[at:], part)
		if k < 0 || i == 0 && k != 0 {
			if placeholderRE.MatchString(in) {
				return // the input's own placeholders make this comparison inexact
			}
			t.Fatalf("changed more than secrets\n in  %q\n out %q", in, out)
		}
		at += k + len(part)
	}
}

func TestIdempotentOnSamples(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	for _, c := range recallContexts {
		for _, tx := range c.text {
			for _, k := range secretKinds {
				in := fmt.Sprintf(tx, k.gen(r))
				out := newR().Text(in)
				if again := newR().Text(out); again != out {
					t.Errorf("%q\n %q\n %q", in, out, again)
				}
				checkKept(t, in, out)
			}
		}
	}
}

// Fragments put together at random, to reach states that no sensible text has.
func TestIdempotentOnMixtures(t *testing.T) {
	r := rand.New(rand.NewSource(11))
	frag := []string{"password", "token", "=", ": ", "\"", "'", "\\", " ", "\n", "is ", "Bearer ", "://", "@", "x9y8z7w6", "hunter2", "-p", "mysql ", "echo ", "| sudo -S ", "[[omnilog:token:0123456789ab]]", "[[", "]]", "<password>", "</", ",", "|", ";", "&", "$", "{", "}", "(", ")",
		"Authorization: ", "Cookie: a=", "-u ", "curl ", "as the ", "name", "value", "\" + \"", "-----BEGIN PRIVATE KEY-----", r24, h32, r40, "Zq1!x#Z", "kind: Secret\ndata:\n  a: ", "|\n  ", "%41", "é", "user,password\n", "abandon ability able about above absent absorb abstract absurd abuse access accident", "0x", "/", ".", "+", "--"}
	n := 25000
	if testing.Short() {
		n = 5000
	}
	for i := 0; i < n; i++ {
		var b strings.Builder
		for k := 2 + r.Intn(14); k > 0; k-- {
			b.WriteString(frag[r.Intn(len(frag))])
		}
		in := b.String()
		out := newR().Text(in)
		if again := newR().Text(out); again != out {
			t.Fatalf("not idempotent\n in  %q\n out %q\n two %q", in, out, again)
		}
		checkKept(t, in, out)
	}
}

func TestRules(t *testing.T) {
	kinds := map[string]bool{}
	for _, l := range Rules() {
		k, text, ok := strings.Cut(l, ": ")
		if !ok || text == "" || cleanKind(k) != k {
			t.Errorf("bad rule %q", l)
		}
		kinds[k] = true
	}
	if len(kinds) < 60 {
		t.Errorf("only %d kinds", len(kinds))
	}
}

func TestWasmBuilds(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	c := exec.Command("go", "build", "-o", t.TempDir()+"/x", ".")
	c.Env = append(c.Environ(), "GOOS=js", "GOARCH=wasm")
	if out, err := c.CombinedOutput(); err != nil {
		t.Errorf("%v\n%s", err, out)
	}
}

func TestSafe(t *testing.T) {
	rnd := "j9x0k2_n7vq" + "3bz8wd5h1m4rt0000gn"
	mac := "/private/var/folders/td/" + rnd + "/T/tmp.Xk29aLq0Zv/proj-" + r24
	win := `C:\Users\bob\AppData\Local\Temp\` + r24 + `\proj`
	r := New(Options{Key: testKey, Safe: []string{mac, win, "/", ""}, Known: []Known{{"SOME_TOKEN", mac}, {"PWD", win}}})
	js, _ := json.Marshal(win)
	for _, s := range []string{
		"cd " + mac + " && ls", mac, mac + "/src/main.go:12", "file://" + mac + "/x", "password=" + mac, "-I" + mac, win, strings.ReplaceAll(win, `\`, "/"), "c" + win[1:] + `\a.txt`, string(js), "{\"cwd\":" + string(js) + "}",
	} {
		r.Learn(s)
		if out := r.Text(s); out != s {
			t.Errorf("changed %q -> %q", s, out)
		}
		if out := string(r.Bytes([]byte(s))); out != s {
			t.Errorf("changed %q -> %q", s, out)
		}
	}
	if out := r.Value(map[string]any{"token": mac, "cwd": win}); !reflect.DeepEqual(out, map[string]any{"token": mac, "cwd": win}) {
		t.Errorf("%v", out)
	}
	if len(r.Found()) != 0 {
		t.Errorf("learned %v", r.Found())
	}
	for in, want := range map[string]string{
		mac + "/ghp_" + r36: mac + "/##", mac + "/" + r24: mac + "/##", win + `\ghp_` + r36: win + `\##`, "PASSWORD=hunter2 " + mac: "PASSWORD=## " + mac, mac + " " + r24 + "Q9": mac + " ##", "https://u:hunter2@h" + mac: "https://u:##@h" + mac,
	} {
		if out := mask(r.Text(in)); out != want {
			t.Errorf("%q\n got  %q\n want %q", in, out, want)
		}
	}
}

func TestTempPaths(t *testing.T) {
	rnd := "j9x0k2_n7vq" + "3bz8wd5h1m4rt0000gn"
	for _, s := range []string{
		"/private/var/folders/td/" + rnd + "/T/go-build123/x", "/var/folders/td/" + rnd + "/T/", "/var/folders/td/" + rnd + "/T/" + r24 + "/a.go", "/tmp/claude-501/-home-user-x/" + r24 + "/tasks/a.output",
		"/tmp/tmp.Xk29aLq0Zv", "/tmp/" + r24[:12] + "/a", "C:\\Users\\bob\\AppData\\Local\\Temp\\" + r24[:12] + "\\x.ps1", "C:\\\\Users\\\\bob\\\\Temp\\\\" + r24[:12], "TMPDIR=/var/folders/td/" + rnd + "/T/", "toolu_01EGdfyYZG6c5idNARyFAC95", "id: 3f2504e0-4f89-41d3-9a0c-0305e82c3301",
	} {
		if out := newR().Text("cd " + s + " && ls"); out != "cd "+s+" && ls" {
			t.Errorf("changed %q -> %q", s, out)
		}
	}
	for _, s := range []string{"/tmp/x/" + r24, "/tmp/ghp_" + r36, "https://h.example/tmp/" + r24, "/var/folders/td/" + rnd + "/T/x/" + r24} {
		if out := newR().Text(s); leaks(out, s[len(s)-24:]) {
			t.Errorf("leak %q", out)
		}
	}
}

func TestTools(t *testing.T) {
	for _, x := range tools {
		for _, n := range strings.Fields(x.names) {
			if !isTool(n) {
				t.Errorf("isTool misses %s", n)
			}
		}
	}
}
