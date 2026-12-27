package redact

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

// The secret is written §...§, as in TestContext. One or more cases for each class of leak
// that attacks through the real program found.
func TestClasses(t *testing.T) {
	for _, c := range []string{
		// passwords that are said
		"root password §sunflower§ does not work on db2", "Set the root password to §sunflower§ and restart", "Reset it: password from §maple77§ to §cedar88§", "Das Passwort lautet §Regenschirm§, bitte testen", "La contraseña de root es §mariposa§ en el servidor",
		"A senha do banco é §jabuticaba§", "Hasło do serwera to §truskawka§", "비밀번호는 §hanbok77§ 입니다", "数据库密码是§xiongmao88§，请测试", "şifre: §karpuz55§", "the passphrase is §quiet otter stones§", "Unlock the disk with §saltmarsh evening§", "ops@example.com / §Kumquat!7§ for the login",
		"PIN §4471§ for the phone", "verification code is §559 102§.", "Safe combination: §24-8-31§", "Backup codes: §a0b1b-7dd22§, §ff91d-2dc00§", "card §4242 4242 4242 4242§ exp 12/29", "Use \"§sprat and mackerel§\" as the passphrase", "the admin user, pw §hamsterwheel§",
		// commands
		"redis-cli -h cache AUTH default §zebracrossing§", "expdp hr/§lavender§@orcl schemas=HR", "aws ssm put-parameter --name /x --type SecureString --value §gingerbread§", "qpdf --encrypt §mortadella§ §pancetta§ 256 -- a.pdf b.pdf", "pdftk a output b user_pw §salami§ owner_pw §coppa§",
		"nmcli dev wifi connect Home password '§ricotta salata§'", "networksetup -setairportnetwork en0 Office §provolone§", "curl --cert client.pem:§scamorza§ https://x.y", "cqlsh -u cassandra -p §marzipan§ 10.0.0.4", "tool login bob §quokka-91§", "cf set-env app DB_PASSWORD §spoonbill§",
		"docker exec -i db mysql -uroot -p§oleander§ app", "xcrun altool -u a@b.c -p §nyou-jvkj-iqka-jurt§", "openssl dgst -sha256 -hmac §semolina§ f", "vault kv put secret/x foo=§schio77§ bar=§thiene§", "dscl . -passwd /Users/bob §oldlobelia§ §newlobelia§", "hashcat -m 0 §" + h32 + "§ words.txt",
		"echo §focaccia§ | gpg --batch --passphrase-fd 0 -d x", "echo \"§asiago§\" | openconnect --passwd-on-stdin -u bob h", "openvpn --auth-user-pass <(printf 'bob\\n§caciocavallo§\\n')", "createuser app <<< §violetpond§", "passwd bob <<EOF\n§conegliano1§\n§conegliano1§\nEOF",
		"p='§laplandbunting§'; mysql -uroot -p\"$p\" -e x", "for p in §rainbowtrout§ §browntrout2§; do sshpass -p \"$p\" ssh h; done", "ssh h 'mysql -u root -p§buttercup§ -e x'", "echo -n '§correct horse battery staple§' | sha256sum", "sed -i 's/changeme/§purplemoor§/' secrets.yml",
		"impacket-psexec 'corp/bob:§Gobyfish2026§@10.0.0.3'", "grep -rn '§loosestrife-44§' .", "adb shell input text '§faenzagran§' # password",
		// source code
		"define('DB_PASSWORD', '§parsnip§');", "new PDO($dsn, 'root', '§kohlrabi§');", "auth := smtp.PlainAuth(\"\", \"a@b.c\", \"§tarragon§\", \"h\")", "db, _ := sql.Open(\"mysql\", \"root:§marjoram§@tcp(127.0.0.1:3306)/app\")", "let password = String::from(\"§burdock§\");",
		"new NetworkCredential(\"bob\", \"§fennelseed§\")", "jwt.sign({ id }, '§bergamot-tea§', { expiresIn: '1h' })", "password_hash(\"§pellestrina§\", PASSWORD_BCRYPT)", "requests.get(u, auth=('bob', '§mazzorbo§'))", "password: process.env.PW || '§devpass123§',", "public string Password { get; set; } = \"§marangfruit§\";",
		"os.environ.get(\"DB_PASSWORD\", \"§trellisrose§\")", "SELECT pgp_sym_encrypt('x', '§livenza§')", "cy.get('#password').type('§Cypress.123§')", "db_password: \"{{ '§tepinchili§' | password_hash('sha512') }}\"", "btoa('ops:§limpkinbird§')", "req.basic_auth 'bob', '§ullucotuber§'", "PRAGMA key = '§wisteria-blooms§';",
		// files
		"<Password><Value>§mirasol§</Value></Password>", "<key>Password</key><string>§huckleberry§</string>", "chpasswd:\n  list: |\n    root:§piment99§\n    bob:§pimiento§\n", "rootpw --plaintext §shishito§\n", "bob * §leekpotato§ *\n# secret", "%any : PSK \"§samphire§\"", "{\"jwt\":{\"key\":\"§dragonbreath§\"}}",
		"+----+----------+\n| id | password |\n+----+----------+\n|  1 | §mayflower§ |\n", "password = \"§coneflower§\"\n~ password = \"§bellflower§\" -> \"§cornflower§\"", "\"DefaultPassword\"=\"§ghost pepper§\"\n\"ProxyPass\"=\"§carolina9§\"", "WIFI:S:Home;T:WPA;P:§imola-gp§;;", "ftp -n h <<E\nuser bob §castelmagno§\nE",
		"HashedSecret: x\nX-Hub-Signature-256: sha256=§" + h64 + "§", "https://hc-ping.com/§3f2504e0-4f89-41d3-9a0c-0305e82c3301§",
	} {
		in := strings.ReplaceAll(c, "§", "")
		for _, m := range regexp.MustCompile(`§([^§]*)§`).FindAllStringSubmatch(c, -1) {
			if out := newR().Value(map[string]any{fieldFor(c): in}).(map[string]any)[fieldFor(c)].(string); strings.Contains(out, m[1]) {
				t.Errorf("leak of %q\n  in  %q\n  out %q", m[1], in, out)
			}
		}
	}
}

func fieldFor(c string) string {
	if w := strings.Fields(c); class[c[0]]&cLower != 0 && len(w) > 2 && !strings.Contains(c, "\n") && (strings.Contains(c, " -") || strings.Contains(c, "/x ") || strings.Contains(c, " login ") || strings.Contains(c, " AUTH ")) {
		return "command"
	}
	return "note"
}

// The output of a command whose purpose is to print a secret.
func TestReveal(t *testing.T) {
	for cmd, out := range map[string]string{
		"pass show web/x": "kudzurootstock", "kubectl get secret x -o jsonpath='{.data.pw}' | base64 -d": "tapioca pearl", "vault read -field=password secret/x": "sago-palm", "pwgen 12 1": "eeNg4aiPhu" + "zz", "op read op://v/i/password": "konjacroot",
		"cat /run/secrets/db": "arrowroots", "echo $DB_PASSWORD": "agaragarjelly", "heroku config:get PW -a x": "carrageenan",
	} {
		r := newR()
		r.Value(map[string]any{"command": cmd})
		if got := r.Value(map[string]any{"stdout": out + "\n"}).(map[string]any)["stdout"]; strings.Contains(got.(string), out) {
			t.Errorf("%s: %q", cmd, got)
		}
	}
	for cmd, out := range map[string]string{"pass show x": "Error: x is not in the password store.", "ls": "kudzurootstock", "cat main.go": "kudzurootstock", "git status": "working tree clean"} {
		r := newR()
		r.Value(map[string]any{"command": cmd})
		if got := r.Value(map[string]any{"stdout": out}).(map[string]any)["stdout"]; got != out {
			t.Errorf("%s: changed to %q", cmd, got)
		}
	}
}

// Bare hex is an object id only where git prints one.
func TestGitIDs(t *testing.T) {
	r := newR()
	r.Learn("git rev-parse HEAD && ./sign")
	for _, s := range []string{h40, h40 + "\n", h40 + " Fix it\n" + h40[:39] + "0 More", "git show " + h40} {
		if got := r.Text(s); got != s {
			t.Errorf("changed %q -> %q", s, got)
		}
	}
	for _, s := range []string{"key " + h40[1:] + "7", "key " + h64, "KEY=" + h40[2:] + "77", "x --hmac " + h64} {
		if got := r.Text(s); got == s {
			t.Errorf("leak %q", s)
		}
	}
	for s, want := range map[string]bool{"git push && ./x": false, "git -C /a/b log -1": true, "git commit -m x": false, "x; git --no-pager show": true} {
		if printsIDs(s) != want {
			t.Errorf("printsIDs(%q)", s)
		}
	}
}

func TestBinaryStrings(t *testing.T) {
	java := func(s string) string { return "\x01\x00" + string(rune(len(s))) + s }
	for _, s := range []string{
		"\x00\x01\x02SQLite\x00\x00password=carrageenan1\x00api_key: " + r36 + "\x00", "\xca\xfe\xba\xbe\x00\x00" + java("DB_PASSWORD") + java("carrageenan1") + java("secretKey") + java(r40) + "\x01\x00\x04Code",
	} {
		out := string(newR().Bytes([]byte(s)))
		if strings.Contains(out, "carrageenan1") || strings.Contains(out, r36) || strings.Contains(out, r40) {
			t.Errorf("leak %q", out)
		}
		if string(newR().Bytes([]byte(out))) != out {
			t.Errorf("not idempotent %q", out)
		}
	}
}

func TestFieldsAndSiblings(t *testing.T) {
	for _, m := range []map[string]any{
		{"element": "Password textbox", "text": "gomasiosalt"}, {"text": "gomasiosalt", "into": "password field"}, {"variables": []any{[]any{"DB_PASSWORD", "gomasiosalt"}}}, {"basic": []any{"bob", "gomasiosalt"}},
		{"file_path": "/x/db_password.txt", "content": "gomasiosalt"}, {"jwt": map[string]any{"key": "gomasiosalt"}}, {"pattern": "gomasio-saltmarsh-91"},
	} {
		if s := strings.ToLower(dump(newR().Value(m))); strings.Contains(s, "gomasio") {
			t.Errorf("leak %s", s)
		}
	}
}

func dump(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestVocabulary(t *testing.T) {
	w := strings.Fields(vocabulary)
	for i, x := range w {
		if i > 0 && w[i-1] >= x {
			t.Fatalf("not sorted: %s %s", w[i-1], x)
		}
		if !listed(x) || listed(x+"q!") {
			t.Fatalf("listed(%q)", x)
		}
	}
}

// Found by the sealed check: these broke a replay.
func TestCodeAndCommitsStay(t *testing.T) {
	id := "5376bbc" + "0f1e2d3c4b5a69788796a5b4c3d2e1f0a"
	for _, s := range []string{
		"key = _process_namespace(key, namespaces, separator)",
		"    password = read_password(prompt)",
		"token = auth.sign(claims)",
		"s = s.replace(anchor, para+anchor)",
		"secret start commit: " + id[:7],
		"8e8b55b Add sort_keys option to unparse\n" + id[:7] + " start",
		"git reset -q --hard " + id[:9],
		"password: " + id,
		"    word = \"Healed\"\n    assert_in_delta 0.8, similarity(word, \"Sealed\")",
		"words = ['apple', 'pear']; word = letter * 3",
		"phrase = 'hello there world'",
		"first_word = 'Alpha'",
		"host = db.test\npassword = {$env['REPORTS_DB_PASSWORD']}\nx = {$_ENV['TOKEN']}",
		"foreach (SECRET_KEYS as $key) {",
		"sub('Makefile', 'bin/INFO: VERSION tools/build.sh\\n\\ttools/info.sh > $@.tmp\\n\\tmv $@.tmp $@\\n\\nbin/x: VERSION')",
	} {
		r := New(Options{Key: []byte("k"), Commits: []string{id}})
		r.Learn(s)
		if got := r.Text(s); got != s {
			t.Errorf("%q became %q", s, got)
		}
	}
	r := New(Options{Key: []byte("k"), Commits: []string{id}})
	for _, s := range []string{"password=x9(kQ!v2", "api_key = " + "5376bbd" + "0f1e2d3c4b5a69788796a5b4c3d2e1f0a"} {
		if got := r.Text(s); got == s {
			t.Errorf("%q was left", s)
		}
	}
}
