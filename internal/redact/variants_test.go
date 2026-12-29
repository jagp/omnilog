package redact

import (
	"fmt"
	"math/rand"
	"os"
	"sort"
	"strings"
	"testing"
)

// human makes the passwords that people make.
func human(r *rand.Rand) string {
	w := func() string {
		return oneOf(r, "falcon", "marble", "walrus", "tulip", "saffron", "cobalt", "juniper", "pelican", "granite", "biscuit", "lantern", "meadow", "cactus", "velvet", "harbor", "thistle", "copper", "mango", "raven", "ember")
	}
	up := func(s string) string { return strings.ToUpper(s[:1]) + s[1:] }
	switch r.Intn(12) {
	case 0:
		return w() + pick(r, digits, 2+r.Intn(3))
	case 1:
		return up(w()) + pick(r, digits, 2+r.Intn(3)) + oneOf(r, "!", "#", "@", "$", "*")
	case 2:
		return up(w()) + oneOf(r, "!", "#", "@", "$") + pick(r, digits, 1+r.Intn(4))
	case 3:
		return w() + "-" + w() + "-" + pick(r, digits, 2)
	case 4:
		return w() + "-" + w()
	case 5:
		return up(w()) + up(w()) + pick(r, digits, 1+r.Intn(2))
	case 6:
		return strings.NewReplacer("a", "4", "e", "3", "o", "0", "i", "1").Replace(up(w())) + pick(r, digits, 2)
	case 7:
		return w() + "_" + pick(r, digits, 3)
	case 8:
		return oneOf(r, "admin", "secret", "test", "welcome", "password", "letmein", "changeme", "qwerty", "root") + pick(r, digits, 3+r.Intn(2)) + oneOf(r, "", "!")
	case 9:
		return oneOf(r, "P@ssw0rd", "Passw0rd", "S3cr3t", "p4ssw0rd", "Pa55word") + pick(r, digits, r.Intn(3)) + oneOf(r, "", "!")
	case 10:
		return pick(r, lowers, 3) + pick(r, digits, 2) + pick(r, uppers, 2) + pick(r, lowers, 2) + pick(r, digits, 1)
	}
	return w() + w()
}

// Places where a password stands for sure; none of them were used to tune the rules one
// by one, the misses are only counted.
var humanPlaces = []string{
	"export APP_PASSWORD=%s", "DB_PASS='%s' ./run.sh", "mysql -u root -p'%s' shop", "psql postgres://app:%s@db/app", "tool --password=%s -v", "tool --password '%s' -v", "tool -u bob -p '%s' x", "curl -u 'bob:%s' https://x.example",
	"sshpass -p '%s' ssh bob@h", "echo '%s' | sudo -S ls", "sudo -S ls <<< '%s'", "docker login -u bob --password-stdin <<< '%s'", "redis-cli -a '%s' ping", "openssl enc -k '%s' -in a", "net user bob '%s' /add", "vault kv put kv/x a='%s'",
	"The password is %s", "The password is '%s'.", "Login with bob / %s", "Use password %s to log in", "log in as admin with password \"%s\"", "Password: %s", "password for bob: %s", "Das Passwort ist %s", "El password es %s", "Le mot de passe est %s", "Пароль: %s",
	"password: %s\nuser: bob\n", "password = \"%s\"\n", "{\"user\":\"bob\",\"password\":\"%s\"}", "<password>%s</password>", "<add key=\"Password\" value=\"%s\"/>", "machine h login bob password %s", "[db]\nuser=a\npassword=%s\nhost=b\n", "Server=x;User Id=sa;Password=%s;",
	"x = login('bob', '%s')\n", "client.auth('bob', '%s')\n", "const password = '%s';\n", "$password = '%s';\n", "String password = \"%s\";\n", "val pw = \"%s\"\n", "conn = connect(user='a', password='%s')\n", "define('DB_PASSWORD', '%s');\n", "os.environ['DB_PASSWORD'] = '%s'\n", "bcrypt.hash('%s', 10)\n", "Credentials.basic(\"bob\", \"%s\")\n",
	"CREATE USER bob WITH PASSWORD '%s';", "ALTER USER 'a'@'%%' IDENTIFIED BY '%s';", "INSERT INTO users (name, password) VALUES ('bob', '%s');", "| user | password |\n|---|---|\n| bob | %s |\n", "user,password\nbob,%s\n", "db:5432:app:bob:%s\n", "wifi password: %s", "pw=%s", "PGPASSWORD=\"%s\" psql",
	"ENV ADMIN_PASSWORD=%s\n", "ENV ADMIN_PASSWORD %s\n", "env:\n  - name: DB_PASSWORD\n    value: %s\n", "variable \"db_password\" {\n  default = \"%s\"\n}\n", "helm install x y --set auth.password=%s", "ansible x -e 'ansible_password=%s'", "ConvertTo-SecureString '%s' -AsPlainText -Force", "requirepass %s\n", "rootpw --plaintext %s\n",
}

func TestHumanPasswords(t *testing.T) {
	seed := int64(20260101)
	if v := os.Getenv("REDACT_SEED"); v != "" {
		fmt.Sscan(v, &seed)
	}
	r := rand.New(rand.NewSource(seed))
	miss, n := 0, 0
	by := map[string]int{}
	ex := map[string]string{}
	for _, p := range humanPlaces {
		for k := 0; k < 60; k++ {
			v := human(r)
			if strings.ContainsAny(v, "@#$!*") && strings.Contains(p, "://") || strings.ContainsAny(v, "$!*#") && strings.HasPrefix(p, "export") {
				continue
			}
			n++
			if out := newR().Text(fmt.Sprintf(p, v)); strings.Contains(out, v) {
				miss++
				by[p]++
				ex[p] = v
			}
		}
	}
	var ks []string
	for k := range by {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool { return by[ks[i]] > by[ks[j]] })
	for _, k := range ks {
		t.Logf("%3d %q, as with %q", by[k], k, ex[k])
	}
	t.Logf("missed %d of %d", miss, n)
	if miss*100 > n {
		t.Errorf("more than 1%%")
	}
}
