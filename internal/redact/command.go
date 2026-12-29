package redact

import "strings"

// arg says where a command takes a secret among its words, for the many tools that need
// nothing special.
type arg struct {
	names string // " a b "
	sub   string // words that must come first, in this order, whatever else is between them
	flags string // the next word is the secret, or what is joined to the flag
	pairs string // the same, with name:secret
	at    int    // the n-th plain word after sub is the secret, -1 the last; 0 none
	hot   bool   // only when a word of the command speaks of a secret
}

var args = [...]arg{
	{names: " redis-cli valkey-cli keydb-cli iredis ", sub: "auth", at: -1},
	{names: " redis-cli valkey-cli keydb-cli iredis ", sub: "requirepass", at: 1},
	{names: " redis-cli valkey-cli keydb-cli iredis ", sub: "masterauth", at: 1},
	{names: " cqlsh cypher-shell couchbase-cli cbq cbbackupmgr beeline arangosh rabbitmqadmin rdesktop altool oc cf twine ovsx vsce conan k3d racadm crackmapexec nxc netexec evil-winrm hydra medusa ncrack xfreerdp keepassxc-cli kpcli mutool telegraf airflow superset ykman aescrypt wp trino osql jf jfrog velero pscp ", flags: " -p "},
	{names: " elasticsearch-users ", sub: "useradd", flags: " -p "},
	{names: " influx ", sub: "password", flags: " -p "},
	{names: " influx ", flags: " -t -p "},
	{names: " dotnet nuget ", sub: "source", flags: " -p "},
	{names: " dotnet nuget ", sub: "sources", flags: " -p -Password "},
	{names: " nuget ", sub: "setapikey", at: 1},
	{names: " evil-winrm crackmapexec nxc netexec ", flags: " -H "},
	{names: " plink pscp psftp putty kitty ", flags: " -pw "},
	{names: " security ", flags: " -P -w -p "},
	{names: " expdp impdp rman exp imp sqlldr sqlplus sqlcl tnsping ", pairs: " / "},
	{names: " p4 ", flags: " -P "},
	{names: " helm ", sub: "registry login", flags: " -p "},
	{names: " aws ", sub: "put-parameter", flags: " --value "},
	{names: " aws ", sub: "secretsmanager", flags: " --secret-string "},
	{names: " aws ", sub: "kms encrypt", flags: " --plaintext "},
	{names: " az ", sub: "secret set", flags: " --value "},
	{names: " az ", sub: "login", flags: " -p "},
	{names: " eas ", sub: "secret:create", flags: " --value "},
	{names: " credstash ", sub: "put", at: 2},
	{names: " chamber ", sub: "write", at: 3},
	{names: " ssm-parameter-store parameter_store ", sub: "put", at: -1},
	{names: " consul etcdctl zkcli.sh zkCli.sh zk ", sub: "put", at: 2, hot: true},
	{names: " etcdctl ", flags: "", pairs: " --user "},
	{names: " pulumi ", sub: "config set", at: 2, hot: true},
	{names: " netlify ntl ", sub: "env:set", at: 2, hot: true},
	{names: " glab ", sub: "variable set", at: 2},
	{names: " glab ", sub: "variable create", at: 2},
	{names: " circleci ", sub: "env-var store", at: -1},
	{names: " doppler infisical ", sub: "secrets set", at: 2},
	{names: " balena ", sub: "env add", at: 2, hot: true},
	{names: " wrangler ", sub: "secret put", at: 2},
	{names: " bw bitwarden-cli ", sub: "login", at: 2},
	{names: " bw bitwarden-cli ", sub: "unlock", at: 1},
	{names: " twilio ", sub: "login", at: 2},
	{names: " ngrok ", sub: "authtoken", at: 1},
	{names: " ngrok ", sub: "add-authtoken", at: 1},
	{names: " wandb cargo sentry-cli surge ", sub: "login", at: -1},
	{names: " cloudflared ", sub: "service install", at: 1},
	{names: " poetry ", sub: "config", at: 3, hot: false},
	{names: " poetry ", sub: "config", at: 2, hot: true},
	{names: " composer ", sub: "config", at: 3},
	{names: " composer ", sub: "config", at: 2, hot: true},
	{names: " neo4j-admin ", sub: "set-initial-password", at: 1},
	{names: " grafana-cli grafana ", sub: "reset-admin-password", at: 1},
	{names: " mysqladmin mariadb-admin ", sub: "password", at: 1},
	{names: " drush ", sub: "upwd", at: 2},
	{names: " drush ", sub: "user:password", at: 2},
	{names: " n98-magerun n98-magerun2 ", sub: "change-password", at: 2},
	{names: " samba-tool ", sub: "setpassword", flags: " --newpassword "},
	{names: " steamcmd ", sub: "+login", at: 2},
	{names: " caddy ", sub: "hash-password", flags: " --plaintext -p "},
	{names: " bcrypt bcrypt-cli bcryptjs argon2-cli ", at: 1},
	{names: " rclone ", sub: "obscure", at: 1},
	{names: " rclone ", sub: "reveal", at: 1},
	{names: " rclone ", sub: "pass", at: 1},
	{names: " mc ", sub: "alias set", at: 4},
	{names: " mc ", sub: "admin user add", at: 3},
	{names: " s3cmd ", sub: "", flags: ""},
	{names: " isql iusql ", at: 3},
	{names: " gsutil ", sub: "signurl", flags: " -p "},
	{names: " dscl ", sub: "-passwd", at: 2},
	{names: " dscl ", sub: "-passwd", at: 3},
	{names: " xh http https ", pairs: " -a --auth "},
	{names: " ldapsearch ldapadd ldapmodify ldapdelete ldapwhoami ldappasswd ldapcompare ", flags: " -w -s "},
	{names: " sipsak ", flags: " -a "},
	{names: " mosquitto_passwd ", sub: "-b", at: 3},
	{names: " snyk doppler codecov semgrep ", sub: "auth", at: -1},
	{names: " squidclient ", flags: " -w "},
	{names: " slappasswd ", flags: " -s "},
	{names: " doveadm ", flags: " -p "},
	{names: " ejabberdctl prosodyctl ", sub: "register", at: 3},
	{names: " ejabberdctl ", sub: "change_password", at: 3},
	{names: " radtest ", at: 2},
	{names: " radtest ", at: 5},
	{names: " rpcclient smbclient smbmap net winexe wmic pth-winexe ", pairs: " -U --user "},
	{names: " netsh ", flags: " key keyMaterial keymaterial "},
	{names: " nmcli ", sub: "password", at: 1},
	{names: " nmcli ", sub: "wifi-sec.psk", at: 1},
	{names: " nmcli ", sub: "802-11-wireless-security.psk", at: 1},
	{names: " wpa_cli ", sub: "psk", at: 1},
	{names: " iw iwconfig ", sub: "key", at: 1},
	{names: " networksetup ", sub: "-setairportnetwork", at: 3},
	{names: " pdftk ", sub: "user_pw", at: 1},
	{names: " pdftk ", sub: "owner_pw", at: 1},
	{names: " pdftk ", sub: "input_pw", at: 1},
	{names: " qpdf ", sub: "--encrypt", at: 1},
	{names: " qpdf ", sub: "--encrypt", at: 2},
	{names: " pdftotext pdftoppm pdfinfo pdfimages pdftocairo pdftohtml ", flags: " -upw -opw "},
	{names: " mcrypt ccrypt ", flags: " -k -K "},
	{names: " veracrypt truecrypt ", flags: " -p "},
	{names: " openssl ", flags: " -hmac -k -K -P "},
	{names: " openssl ", sub: "passwd", at: -1},
	{names: " mkpasswd ", at: 1},
	{names: " hashcat john ", flags: " --show "},
	{names: " sendemail sendEmail ", flags: " -xp "},
	{names: " swaks sipp sipsak ", flags: " -ap "},
	{names: " irssi ", flags: " -w "},
	{names: " signal-cli ", sub: "verify", at: 1},
	{names: " ykman yubico-piv-tool ykpersonalize ", flags: " -P -n -N -m "},
	{names: " ykman ", sub: "oath accounts add", at: 2},
	{names: " oathtool ", at: 1},
	{names: " totp-cli 2fa ", sub: "add", at: 2},
	{names: " tpm2_unseal tpm2_create tpm2_nvread tpm2_createprimary ", flags: " -p -P "},
	{names: " bitcoin-cli litecoin-cli dogecoin-cli ", sub: "walletpassphrase", at: 1},
	{names: " bitcoin-cli litecoin-cli dogecoin-cli ", sub: "encryptwallet", at: 1},
	{names: " bitcoin-cli litecoin-cli dogecoin-cli ", sub: "importprivkey", at: 1},
	{names: " snmpusm ", sub: "passwd", at: 1},
	{names: " snmpusm ", sub: "passwd", at: 2},
	{names: " net-snmp-create-v3-user ", flags: " -A -X "},
	{names: " signtool ", flags: " /p "},
	{names: " schtasks ", flags: " /rp /p "},
	{names: " certutil ", flags: " -p "},
	{names: " tasklist taskkill systeminfo driverquery openfiles gpresult eventcreate ", flags: " /p "},
	{names: " expo eas ", sub: "login", flags: " -p "},
	{names: " hey ", flags: "", pairs: " -a "},
	{names: " jenkins-cli java ", flags: "", pairs: " -auth "},
	{names: " mix ", sub: "hex.organization auth", flags: " --key "},
	{names: " adb ", sub: "input text", at: 1, hot: true},
	{names: " xdotool ydotool wtype ", sub: "type", at: -1, hot: true},
	{names: " virsh ", sub: "secret-set-value", at: 2},
	{names: " mongosh mongo ", flags: " -p "},
	{names: " mysql_config_editor ", flags: " -p "},
	{names: " useradd usermod adduser ", flags: " -p "},
	{names: " sc sc.exe ", sub: "password=", at: 1},
	{names: " npm yarn pnpm ", sub: "authtoken", at: 1},
}

func nameHash(s string) uint32 {
	h := uint32(len(s))
	for i := 0; i < len(s); i++ {
		h = h*31 + uint32(s[i])
	}
	return (h ^ h>>13) & 8191
}

// userFlags are flags for a user name; next to one, -p X and its like give a password.
const userFlags = " -u -U -l --user --username --login -user -username /u /user --uid -un "

// notLogin reports commands whose -u and -p mean something else.
func notLogin(w string) bool {
	switch w {
	case "docker", "podman", "nerdctl", "mkdir", "cp", "rsync", "install", "git", "python", "python3", "pytest", "grep", "rg", "sort", "diff", "patch", "netstat", "ss", "lsof", "ps",
		"ssh", "scp", "sftp", "unshare", "id", "su", "sudo", "top", "strace", "perf", "tar", "touch", "date", "uname", "go", "cargo", "make", "cmake", "node", "deno", "bun", "jq",
		"sed", "awk", "find", "xargs", "tr", "cut", "uniq", "head", "tail", "set", "read", "export", "declare", "chown", "kill", "killall", "pkill", "systemctl", "journalctl", "fuser",
		"bash", "sh", "zsh", "env", "watch", "parallel", "nice", "ionice", "time", "script", "tee", "test", "sshd", "nc", "nmap", "socat", "iptables", "ip", "route", "tmux", "screen",
		"crontab", "apt", "apt-get", "yum", "dnf", "apk", "brew", "pip", "pip3", "npm", "npx", "pnpm", "yarn", "bower", "gem", "bundle", "tsc", "eslint", "prettier", "black", "ruff",
		"mypy":
		return true
	}
	return false
}

// wrappers reports words that run the command that follows them.
func wrappers(w string) bool {
	switch w {
	case "sudo", "doas", "env", "nohup", "time", "exec", "command", "npx", "bunx", "pnpx", "uvx", "xargs", "then", "do", "else", "if", "while", "until", "!", "nice", "stdbuf", "RUN",
		"CMD", "ENTRYPOINT", "-", "$", ">", "%", "#", "+", "run:", "script:":
		return true
	}
	return false
}

// commands finds the commands of a short text and the secrets among their words.
func (sc *scanner) commands() {
	sc.segment(0, len(sc.s), 0)
}

func (sc *scanner) segment(p, end, depth int) {
	s := sc.s
	var store [32]shellWord
	for p < end {
		c := s[p]
		if c <= ' ' || class[c]&cShell != 0 {
			p++
			continue
		}
		words, e := shellWords(s[:end], p, store[:0])
		if len(words) >= 2 {
			sc.oneCommand(words)
			for i, w := range words {
				if w.e-w.s < 6 {
					continue
				}
				raw := s[w.s:w.e]
				if k := strings.Index(raw, "$("); k >= 0 {
					if depth < 3 {
						sc.segment(w.s+k+2, min(end, max(e, w.e)), depth+1)
					}
				} else if i > 0 && depth < 3 && isQuote(raw[0]) && strings.IndexByte(raw, ' ') > 0 && strings.IndexByte(w.val, ' ') > 0 { // bash -c '...', ssh host '...'
					sc.segment(w.s+1, w.e-1, depth+1)
				}
			}
		}
		p = max(e, p+1)
	}
}

// oneCommand looks at one command with its words.
func (sc *scanner) oneCommand(w []shellWord) {
	// Step over assignments and wrappers to the command itself.
	for k := 0; k < 12 && len(w) > 1; k++ {
		v := w[0].val
		if v == "" || wrappers(v) || strings.IndexByte(v, '=') > 0 && class[v[0]]&cIdent != 0 && classesIn(v[:strings.IndexByte(v, '=')])&^(cAlnum|cIdent|cTok|cHex) == 0 {
			w = w[1:]
			continue
		}
		break
	}
	if len(w) < 2 {
		return
	}
	name := w[0].val
	if k := strings.LastIndexAny(name, `/\`); k >= 0 {
		name = name[k+1:]
	}
	name = strings.TrimSuffix(name, ".exe")
	if name == "" || len(name) > 30 || strings.IndexByte(name, ' ') >= 0 {
		return
	}
	rest := w[1:]
	if !notLogin(name) {
		sc.beside(name, rest)
	}
	h := nameHash(name)
	if argNames[h>>6]&(1<<(h&63)) != 0 {
		for i := range args {
			if a := &args[i]; strings.Contains(a.names, name) && inList(a.names, name) {
				sc.fits(a, rest)
			}
		}
	}
	if name == "xcrun" || name == "python3" || name == "python" || name == "java" || name == "docker" || name == "kubectl" || name == "podman" || name == "docker-compose" {
		for i := range rest { // xcrun altool, python -m twine, docker exec db mysql
			if v := rest[i].val; v != "" && v[0] != '-' && i+1 < len(rest) {
				if h := nameHash(v); argNames[h>>6]&(1<<(h&63)) != 0 || v == "sh" || v == "bash" {
					sc.oneCommand(rest[i:])
				}
				if isTool(v) {
					sc.toolArgs(v, rest[i+1:])
				}
			}
		}
	}
	for i := 0; i+1 < len(rest); i++ { // --server.password x
		if v := rest[i].val; len(v) > 6 && v[0] == '-' && strings.IndexByte(v, '.') > 0 && strings.IndexAny(v, "=/ ") < 0 && classify(strings.TrimLeft(v, "-")) >= clsSecret {
			sc.addArg(rest[i+1], 0, clsPassword, "password")
		}
	}
	if sc.field == fieldCommand && !notLogin(name) {
		sc.anyTool(rest)
	}
	sc.told(name, w)
	if name == "echo" {
		sc.said(w)
	}
	switch name {
	case "grep", "egrep", "rg", "ag", "ack", "findstr", "zgrep", "Select-String", "git":
		for i, x := range rest {
			if x.val == "" || x.val[0] == '-' || name == "git" && (i == 0 || rest[0].val != "grep") {
				continue
			}
			sc.pattern(x.s, x.e)
			break
		}
	case "uci":
		for _, x := range rest {
			if k := strings.IndexByte(x.val, '='); k > 0 && (strings.HasSuffix(x.val[:k], ".key") || classify(x.val[:k]) >= clsToken) {
				sc.addArg(x, k+1, clsPassword, "password")
			}
		}
	case "vault", "bao":
		sc.assignedWords(rest, "kv", "put", "patch")
	case "hashcat", "john":
		for _, x := range rest {
			if len(x.val) >= 32 && hexOnly(x.val) {
				sc.addArg(x, 0, clsPassword, "password-hash")
			}
		}
	case "sops":
		if n := len(rest); n >= 2 {
			for _, x := range rest {
				if k := strings.LastIndex(x.val, `] "`); k > 0 {
					sc.addArg(shellWord{x.s, x.e, strings.TrimRight(x.val, `"`)}, k+3, clsPassword, "secret")
				}
			}
		}
	case "smbclient": // smbclient //host/share x -U bob
		if v := rest[0].val; len(rest) > 1 && (strings.HasPrefix(v, "//") || strings.HasPrefix(v, "\\")) && rest[1].val != "" && rest[1].val[0] != '-' {
			sc.addArg(rest[1], 0, clsPassword, "password")
		}
	case "bundle":
		for _, x := range rest {
			if k := strings.IndexByte(x.val, ':'); rest[0].val == "config" && k > 0 && !strings.Contains(x.val, "://") {
				if classesIn(x.val[:k])&cDigit != 0 && hexOnly(x.val[:k]) {
					k = -1
				}
				sc.addArg(x, k+1, clsPassword, "password")
			}
		}
	case "npm", "yarn", "gem", "pnpm":
		for i, x := range rest {
			if i > 0 && rest[i-1].val == "--otp" {
				sc.addArg(x, 0, clsPassword, "password")
			}
		}
	}
	for _, x := range rest { // impacket: domain/bob:x@host
		v := x.val
		k, c, e := strings.IndexByte(v, '/'), strings.IndexByte(v, ':'), strings.LastIndexByte(v, '@')
		if (k > 0 && c > k+1 || k < 0 && c > 1 && class[v[0]]&cIdent != 0 && letters(strings.Trim(v[:c], "0123456789")) && e+1 < len(v) && isAlnum(v[e+1])) && e > c+3 && !strings.Contains(v, "://") && !after(v, e, "@sha") && !isRef(v[c+1:e], 0) {
			if j := strings.Index(sc.s[x.s:x.e], v[c:e]); j >= 0 {
				sc.add(x.s+j+1, x.s+j+e-c, "password", e-c > 6)
			}
		}
	}
	for _, x := range rest { // redis: ACL SETUSER bob on >password
		if strings.HasPrefix(x.val, ">") && len(x.val) > 4 && strings.Contains(name, "redis") {
			sc.addArg(x, 1, clsPassword, "password")
		}
	}
}

// anyTool looks at the arguments of a tool that nobody listed: what comes after a word such
// as unlock or activate, and short random words.
func (sc *scanner) anyTool(rest []shellWord) {
	after, since := false, 0 // unlock, login, create-user, and how many words ago
	for i, x := range rest {
		v := x.val
		if v == "" || strings.IndexByte(v, ' ') >= 0 {
			after = false
			continue
		}
		if v[0] == '-' {
			continue
		}
		t := codeStrength(v)
		flag := ""
		if i > 0 && len(rest[i-1].val) > 1 && rest[i-1].val[0] == '-' {
			flag = rest[i-1].val
		}
		c := classesIn(v)
		random := t == 2 && len(v) >= 10 && len(v) < 24 && c&(cUpper|cLower|cDigit) == cUpper|cLower|cDigit && strings.IndexAny(v, "-_./:@") < 0 && !hexOnly(v)
		short := len(flag) == 2 && strings.IndexByte("tkpasTKPAS", flag[1]) >= 0 && c&(cUpper|cLower) != 0 && (t == 2 && strings.IndexAny(v, "./:") < 0 || t > 0 && (sc.hot() || strings.IndexByte("kKpP", flag[1]) >= 0 && !ordinary(v)))
		if len(flag) > 3 && t > 0 && (classesIn(v)&(cUpper|cLower) != 0 || strings.IndexAny(v, "-#*") > 0) { // --bypass 90-14-22
			all, last, _ := senses(flag)
			short = short || all&lexM != 0 && last&lexM != 0 && !isUUID(v)
		}
		word := after && flag == "" && (t > 0 && c&(cUpper|cLower) != 0 || t > 0 && len(v) >= 6 || strings.HasPrefix(lowerOf(rest[max(0, i-1)].val), "unlock") && len(v) >= 8 && lettersOnly(v) && !ordinary(v))
		if after && flag == "" && t == 0 && strings.HasPrefix(lowerOf(rest[max(0, i-1)].val), "unlock") && len(v) >= 6 && c&cDigit != 0 && c&(cUpper|cLower) != 0 && strings.IndexAny(v, "/.:=") < 0 && !isUUID(v) {
			word = true // unlock badger_window42
		}
		if random || short || word {
			sc.addArg(x, 0, clsPassword, "password")
		}
		if since++; flag == "" && t > 0 && after && len(v) == 4 && c&(cUpper|cLower) == 0 && (i+1 < len(rest) && len(rest[i+1].val) == 4 || since > 1 && len(rest[i-1].val) == 4) {
			sc.addArg(x, 0, clsPassword, "password") // login 4412 8830 1975 6206
		}
		if flag == "" && t == 0 && lettersOnly(strings.ReplaceAll(v, "-", "")) || flag == "" && t == 0 && letters(v) {
			all, _, _ := senses(v)
			was := after && since < 2
			if !was {
				since = 0
			}
			after = was || strings.HasSuffix(v, "user") || strings.HasPrefix(v, "user") || strings.HasSuffix(v, "pass") || strings.HasSuffix(v, "passwd") || all&lexV != 0 && v != "try" && v != "use" || all&(lexM|lexP) != 0 || inList(" auth authenticate authorize activate join pair link connect redeem claim enroll provision adopt register unseal decrypt enable login ", lowerOf(v))
		}
	}
}

// assignedWords takes every name=X of `vault kv put path a=X`.
func (sc *scanner) assignedWords(w []shellWord, sub string, verbs ...string) {
	if len(w) < 3 || w[0].val != sub {
		return
	}
	for _, v := range verbs {
		if w[1].val != v {
			continue
		}
		for _, x := range w[2:] {
			if k := strings.IndexByte(x.val, '='); k > 0 && x.val[0] != '-' && len(x.val)-k > 4 && x.val[k+1] != '@' {
				sc.addArg(x, k+1, clsPassword, "secret")
			}
		}
	}
}

// beside takes X from -p X when the same command names a user, and from --user a:X.
func (sc *scanner) beside(name string, w []shellWord) {
	user := false
	for i := range w {
		v := w[i].val
		if len(v) < 2 || v[0] != '-' && v[0] != '/' {
			continue
		}
		f := v
		if k := strings.IndexAny(v, "=:"); k > 0 {
			f = v[:k]
		}
		if !inList(userFlags, f) && !(len(v) < 6 && v[0] == '-' && v[1] != '-' && v[len(v)-1] == 'u' && f == v && name == "curl") && !(len(v) > 2 && v[1] == 'u' && v[0] == '-' && f == v && !hasLong(v)) {
			continue
		}
		user = true
		if i+1 < len(w) && f == v {
			x := w[i+1].val
			if k := strings.IndexByte(x, ','); k > 0 && f == "-u" && len(x)-k > 4 && !ordinary(x[k+1:]) && strings.IndexAny(x[k+1:], "/,= ") < 0 { // lftp: open -u bob,x
				sc.addArg(w[i+1], k+1, clsPassword, "password")
				continue
			}
			if k := strings.IndexByte(x, ':'); k > 0 && strings.IndexByte(x[k+1:], '/') < 0 && classesIn(x[k+1:])&(cUpper|cLower) != 0 && strings.IndexByte(x[k+1:], ':') < 0 {
				sc.addArg(w[i+1], k+1, clsPassword, "password")
			}
		}
	}
	for i := range w {
		v := w[i].val
		if i == 0 || w[i-1].val == "" {
			continue
		}
		if user && len(v) >= 7 && v[0] == '-' && (v[1] == 'p' || v[1] == 'w' || v[1] == 'P') && v[2] != '-' && (v[2] == '=' || !ordinary(v[1:])) && strings.IndexAny(v, "/:") < 0 {
			if v[2] == '=' {
				sc.addArg(w[i], 3, clsPassword, "password")
			} else if classesIn(v)&(cUpper|cLower) != 0 && !ordinary(v[2:]) && strings.IndexByte(v, '=') < 0 {
				sc.addArg(w[i], 2, clsPassword, "password")
			}
			continue
		}
		if strings.HasPrefix(name, "mysql") || strings.HasPrefix(name, "maria") || name == "psql" { // -p alone asks
			continue
		}
		switch w[i-1].val {
		case "-p", "-P", "-pw", "-w", "/p", "-pass", "--pw":
			if user && v != "" && v[0] != '-' && classesIn(v)&(cUpper|cLower) != 0 && strings.IndexAny(v, "/=") < 0 && !isPath(v) {
				sc.addArg(w[i], 0, clsPassword, "password")
			}
		case "--cert", "--proxy-cert", "-E":
			if k := strings.LastIndexByte(v, ':'); k > 2 && k < len(v)-3 && strings.IndexByte(v[k:], '\\') < 0 {
				sc.addArg(w[i], k+1, clsPassword, "password")
			}
		}
	}
}

func hasLong(v string) bool { return len(v) > 3 && classesIn(v[2:])&cUpper == 0 && ordinary(v[1:]) }

func lowerOf(s string) string {
	if classesIn(s)&cUpper == 0 {
		return s
	}
	b := make([]byte, len(s))
	for i := range b {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c |= 0x20
		}
		b[i] = c
	}
	return string(b)
}

// fits applies one row of args.
func (sc *scanner) fits(a *arg, w []shellWord) {
	if a.hot {
		h := false
		for _, x := range w {
			h = h || len(x.val) < 200 && (hot(x.val) || len(x.val) > 3 && classify(x.val) >= clsWeak)
		}
		if !h {
			return
		}
	}
	at := 0
	for _, want := range strings.Fields(a.sub) {
		for at < len(w) && lowerOf(w[at].val) != want && !(strings.HasSuffix(want, "token") && strings.HasSuffix(lowerOf(w[at].val), want)) {
			at++
		}
		if at == len(w) {
			return
		}
		at++
	}
	if a.flags != "" {
		for i := range w {
			v := w[i].val
			if i > 0 && (inList(a.flags, w[i-1].val) || w[i-1].val != "" && w[i-1].val[0] == '/' && len(w[i-1].val) < 6 && inList(a.flags, lowerOf(w[i-1].val))) && !strings.HasPrefix(v, "--") {
				sc.addArg(w[i], 0, clsPassword, "password")
			} else if k := strings.IndexAny(v, ":="); k > 1 && inList(a.flags, v[:k]) {
				sc.addArg(w[i], k+1, clsPassword, "password")
			}
		}
	}
	if a.pairs == " / " { // user/password@service
		for _, x := range w {
			if k := strings.IndexByte(x.val, '/'); k > 0 && strings.IndexByte(x.val, '=') < 0 {
				v := x.val[k+1:]
				if e := strings.LastIndexByte(v, '@'); e > 0 {
					v = v[:e]
				} else if len(w) > 1 && x.s != w[0].s {
					continue
				}
				if j := strings.Index(sc.s[x.s:x.e], "/"+v); j >= 0 && len(v) >= 3 && !isRef(v, 0) && strings.IndexByte(v, '/') < 0 {
					sc.add(x.s+j+1, x.s+j+1+len(v), "password", len(v) >= 6)
				}
			}
			break
		}
	} else if a.pairs != "" {
		for i := range w {
			if i > 0 && inList(a.pairs, w[i-1].val) {
				if k := strings.IndexAny(w[i].val, ":%"); k > 0 {
					sc.addArg(w[i], k+1, clsPassword, "password")
				}
			}
		}
	}
	if a.at == 0 {
		return
	}
	n := 0
	last := -1
	for i := at; i < len(w); i++ {
		v := w[i].val
		if v == "" || v[0] == '-' && len(v) > 1 && !strings.HasPrefix(a.sub, "-") || strings.IndexByte("<>", v[0]) >= 0 {
			if v != "" && v[0] == '>' {
				break
			}
			continue
		}
		if i > 0 && len(w[i-1].val) == 2 && w[i-1].val[0] == '-' && i > at && a.at < 0 && a.sub == "" {
			continue
		}
		n++
		last = i
		if n == a.at {
			sc.addPlain(w[i])
			return
		}
	}
	if a.at < 0 && last >= 0 {
		sc.addPlain(w[last])
	}
}

func (sc *scanner) addPlain(x shellWord) {
	from := 0
	if k := strings.IndexByte(x.val, ':'); k > 0 && k < len(x.val)-3 && letters(x.val[:k]) && !strings.Contains(x.val, "://") { // user:password
		from = k + 1
	}
	if v := x.val[from:]; len(v) < 3 || strings.HasPrefix(v, "http") || v == "stdin" || digestName(v) == len(v) {
		return
	}
	sc.addArg(x, from, clsPassword, "password")
}

// consumers are commands that read a secret from standard input. Each is looked for in the
// line that has the pipe or <<<.
var consumers = [...]string{"password-stdin", "passwd-stdin", "passphrase-fd", "passwd-on-stdin", "pass-stdin", "token-stdin", "key-stdin", "with-token", "sudo -S", "sudo --stdin", "su -", "su root", "| su ", "kinit", "passwd", "chpasswd", "cryptsetup", "vncpasswd",
	"secret create", "secrets create", "secret put", "secret set", "secrets set", "versions add", "env add", "op signin", "bw login", "bw unlock", "pass insert", "gopass insert", "secret-tool store", "keyring set", "createuser", "openconnect", "obscure -", "wg set", "wg pubkey",
	"ssh-add", "ssh-askpass", "smbpasswd", "argon2", "bcrypt", "wpa_passphrase", "mysql_config_editor", "npm login", "docker login", "auth login", "auth-user-pass", "age -d", "age --decrypt", "elasticsearch-keystore", "elasticsearch-reset-password", "kpcli", "keepassxc", "--stdin", "pdbedit", "encrypt_string", "keyctl", "systemd-creds", "password-file", "pass-file", "passfile", "passphrase-file", "age -p", "age --passphrase", "net user", "keepass", "useradd", "signin", "snowsql", "sql connect", "adduser", "--ask", "ansible ", "ansible-playbook ", "psql -W", " -W ", "--password <<<", "npm adduser", "npm-cli-login", "changepassword", "read -s", "read -r -s", "read -rs", "mysql_secure_installation", "zip -e", "zip -r -e", "AUTH LOGIN", "AUTH PLAIN", "from-file", "sshpass -f", "ykman", "sftp ", "ConvertTo-SecureString", "password_hash", "zfs create", "zfs load-key", "zpool create", "luksOpen", "luksFormat", "keystore add"}

// fedLine reports whether the line from a to b has a command that reads a secret.
func (sc *scanner) fedLine(l string) bool {
	for _, c := range consumers {
		if sc.grams.has(c) && strings.Contains(l, c) {
			return true
		}
	}
	return false
}

func hashing(l string) bool {
	for _, w := range [...]string{"sum", "dgst", "openssl sha", "openssl md5"} {
		if k := strings.Index(l, w); k > 2 && (w != "sum" || strings.HasSuffix(l[:k], "md5") || strings.HasSuffix(l[:k], "sha") || class[l[k-1]]&cDigit != 0) {
			return true
		}
	}
	return false
}

// feeding takes X from `echo X | cmd`, `cmd <<< X`, `cmd <(echo X)` and here-documents
// when cmd is one of the consumers.
func (sc *scanner) feeding() {
	s := sc.s
	for a := 0; a < len(s); {
		z := lineBreak(s, a)
		l := s[a:z]
		if k := strings.Index(l, "<<"); k > 0 && !after(l, k, "<<<") && strings.IndexByte(l, '>') >= 0 { // cat > creds.txt <<EOF
			for _, w := range strings.Fields(l) {
				if w = strings.TrimLeft(w, ">"); secretsFile(w) && w[0] != '<' {
					e := len(s)
					m := strings.Trim(strings.Fields(l[k:] + " x")[0], "<-'\"")
					if m == "" {
						m = "EOF"
					}
					if x := strings.Index(s[z:], "\n"+m); x >= 0 {
						e = z + x
					}
					if z+1 < e {
						sub := scanner{s: s[z+1 : e]}
						sub.listed()
						for _, x := range sub.spans {
							sc.add(z+1+x.s, z+1+x.e, x.kind, x.global)
						}
					}
					break
				}
			}
		}
		if (sc.grams.has("sum") || sc.grams.has("openssl")) && hashing(l) {
			for _, name := range [...]string{"echo ", "printf ", "<<< "} { // echo -n x | sha256sum
				if k := strings.Index(l, name); k >= 0 {
					w, _ := shellWords(s, a+k+len(name), nil)
					for _, x := range w {
						if x.e <= z && len(x.val) >= 6 && x.val[0] != '-' && !ordinary(x.val) && strings.IndexAny(x.val, "/$%\\") < 0 {
							sc.fedValue(x)
						}
					}
				}
			}
		}
		if len(l) > 2000 || strings.IndexByte(l, '|') < 0 && strings.IndexByte(l, '<') < 0 || !sc.fedLine(l) {
			a = z + 1
			continue
		}
		for p := a; p < z; p++ {
			switch {
			case after(s, p, "<<<"):
				if w, _ := shellWords(s, p+3, nil); len(w) > 0 && w[0].s < z {
					sc.fedValue(w[0])
				}
				p += 2
			case after(s, p, "<<") && p > a && !strings.Contains(l, "sftp"):
				for q, n := z+1, 0; q < len(s) && n < 4; n++ { // a few lines of a here-document
					e := lineBreak(s, q)
					if v := strings.TrimRight(s[q:e], "\r"); strings.IndexByte(v, ' ') < 0 && len(v) >= 4 && !(len(v) <= 8 && classesIn(v)&cLower == 0 && letters(v)) {
						sc.fedValue(shellWord{q, q + len(v), v})
					} else {
						break
					}
					q = e + 1
				}
				p = z
			case after(s, p, "echo ") || after(s, p, "printf ") || after(s, p, "print "):
				if p > a && isAlnum(s[p-1]) {
					continue
				}
				q := p + strings.IndexByte(s[p:], ' ')
				w, e := shellWords(s, q, nil)
				for e < z && (s[e] == ' ' || isQuote(s[e])) {
					e++
				}
				if e >= z || s[e] != '|' && !(p > 1 && s[p-1] == '(') {
					continue
				}
				if !sc.fedLine(l[max(0, min(e-a-1, len(l))):]) && !(p > a && s[p-1] == '(' && sc.fedLine(l[:p-a])) {
					continue
				}
				for i, x := range w {
					if x.val == "" || x.val[0] == '-' && len(x.val) <= 3 || i == 0 && len(w) > 1 && strings.IndexByte(x.val, '%') >= 0 {
						continue
					}
					sc.fedValue(x)
				}
				p = max(p, e-1)
			}
		}
		a = z + 1
	}
}

// stored takes a:X and X from `echo a:X > file` when the file is one that holds secrets.
func (sc *scanner) stored() {
	s := sc.s
	for at, n := 0, 0; n < 40; n++ {
		k := strings.IndexByte(s[at:], '>')
		if k < 0 {
			return
		}
		k += at
		at = k + 1
		for at < len(s) && (s[at] == '>' || s[at] == ' ') {
			at++
		}
		e := at
		for e < len(s) && class[s[e]]&cBreak == 0 && class[s[e]]&cShell == 0 {
			e++
		}
		if e-at < 3 || !secretFile(s[at:e]) {
			continue
		}
		l := commandLine(s, k)
		for _, name := range [...]string{"echo ", "printf "} {
			x := strings.LastIndex(l, name)
			if x < 0 {
				continue
			}
			w, _ := shellWords(s, k-len(l)+x+len(name), nil)
			for _, y := range w {
				if y.s >= k || y.val == "" || y.val[0] == '-' || y.val[0] == '%' || strings.IndexByte(y.val, ' ') >= 0 || strings.Count(y.val, ":") > 2 {
					continue
				}
				if c := strings.IndexByte(y.val, ':'); c > 0 || !ordinary(y.val) && strings.IndexAny(y.val, "=/.") < 0 {
					sc.fedValue(y)
				}
			}
		}
	}
}

// secretFile reports whether the name of a file says that it holds passwords.
func secretFile(f string) bool {
	l := lowerOf(f)
	for _, w := range [...]string{"passw", "secret", "cred", "netrc", "pgpass", "htpasswd", "/ppp/", ".pwd", "vault_pass", "token", "sasl", "auth", ".pw", ".pass", "private", "api_key", "apikey", "passphrase"} {
		if strings.Contains(l, w) {
			return true
		}
	}
	return strings.HasSuffix(l, ".key") || strings.HasSuffix(l, ".pin") || strings.HasSuffix(l, "/pap")
}

// fedValue takes a word that is a secret, or some lines of which the last ones are.
func (sc *scanner) fedValue(w shellWord) {
	raw := sc.s[w.s:w.e]
	k := strings.Index(raw, `\n`)
	if k < 0 {
		sc.pipedValue(w)
		return
	}
	at := 0
	parts := strings.Split(raw, `\n`)
	for i, p := range parts {
		v := strings.Trim(p, `$'"`)
		from := at + strings.Index(p, v)
		at += len(p) + 2
		if i == 0 && len(parts) > 1 && strings.Trim(parts[1], `$'"`) != "" && strings.Trim(parts[1], `$'"`) != v || len(v) < 4 || strings.IndexByte(v, '@') > 0 && strings.IndexByte(v, '.') > 0 {
			continue // the user name comes first
		}
		if !isRef(v, '\'') && !strings.Contains(v, phOpen) {
			sc.add(w.s+from, w.s+from+len(v), "password", len(v) >= 6)
		}
	}
}

// said takes X from `echo X` in a command line that speaks of secrets.
func (sc *scanner) said(w []shellWord) {
	if len(w) != 2 || len(w[1].val) < 6 || !sc.hot() {
		return
	}
	if v := w[1].val; !ordinary(v) && !camel(v) && isAlnum(v[0]) && strings.IndexAny(v, " /$.:=*%{}()<>[]\\") < 0 && classify(v) == 0 {
		sc.addArg(w[1], 0, clsPassword, "password")
	}
}

// told takes secrets by the names around them, whatever the tool: `set-env app DB_PASSWORD x`,
// `reset-password bob x`, `--from-literal=a=x`. w[0] is the command itself.
func (sc *scanner) told(name string, w []shellWord) {
	last := -1
	speaks := false
	for i, x := range w {
		v := x.val
		if v == "" || len(v) > 200 {
			continue
		}
		if strings.HasPrefix(v, "--from-literal=") {
			if k := strings.IndexByte(v[15:], '='); k > 0 {
				sc.addArg(x, 16+k, clsPassword, "secret")
			}
			continue
		}
		if v[0] == '-' {
			continue
		}
		if k := strings.IndexByte(v, '['); k > 4 && v[len(v)-1] == ']' && strings.Contains(v[:k], "passw") { // rake users:reset_password[bob,x]
			if c := strings.LastIndexByte(v, ','); c > k && c+5 < len(v) {
				if j := strings.Index(sc.s[x.s:x.e], v[c+1:len(v)-1]); j >= 0 {
					sc.add(x.s+j, x.s+j+len(v)-c-2, "password", true)
				}
			}
			continue
		}
		if i > 0 && w[i-1].val != "" && w[i-1].val[0] == '-' {
			if f := w[i-1].val; strings.Contains(f, "auth") || strings.Contains(f, "cred") || strings.Contains(f, "userpass") { // --proxyauth bob:x
				if k := strings.IndexByte(v, ':'); k > 0 && k < len(v)-3 && !strings.Contains(v, "://") && !ordinary(v[k+1:]) {
					sc.addArg(x, k+1, clsPassword, "password")
				}
			}
		}
		if i > 1 {
			if p := w[i-1].val; len(p) > 3 && len(p) < 60 && classesIn(p)&cLower == 0 && strings.IndexByte(p, '_') > 0 && classify(p) >= clsSecret && class[v[0]]&cBreak == 0 && !notLogin(name) && name != "echo" && name != "unset" && v != "-" && classify(v) == 0 {
				sc.addArg(x, 0, clsPassword, "secret")
			}
		}
		last = i
		if i < 3 && last < len(w)-1 {
			b := v[strings.LastIndexByte(v, '/')+1:]
			if k := strings.IndexByte(b, '.'); k > 0 {
				b = b[:k]
			}
			for _, p := range [...]string{"password", "passwd", "login", "signin", "set-pw", "credential", "passphrase"} {
				speaks = speaks || strings.Contains(b, p) && len(b) < 30
			}
		}
	}
	if !speaks || last < 2 || notLogin(name) {
		return
	}
	v := w[last].val
	if p := w[last-1].val; p != "" && p[0] == '-' && classify(strings.TrimLeft(p, "-")) == 0 { // the value of some other flag
		return
	}
	if isUUID(v) && (w[last-1].val == "auth" || w[last-1].val == "login") {
		sc.addArg(w[last], 0, clsPassword, "password")
	}
	if len(v) >= 6 && !ordinary(v) && strings.IndexAny(v, "/.:=@,()*?[]{}$<>") < 0 && (strings.IndexByte(v, ' ') < 0 || strings.IndexByte(w[last-1].val, '@') > 0) && (strings.IndexAny(v, "- ") > 0 || classesIn(v)&cDigit != 0) {
		sc.addArg(w[last], 0, clsPassword, "password")
	}
}

// quoted takes the quoted words of a command line that speaks of a secret when they are
// no words of technical text.
func (sc *scanner) quoted() {
	s := sc.s
	if len(s) > 1<<12 {
		return
	}
	for a := 0; a < len(s); {
		z := lineBreak(s, a)
		l := s[a:z]
		at := a
		a = z + 1
		if len(l) > 2000 || strings.IndexAny(l, "'\"") < 0 || !hot(l) && !(sc.field == fieldProse && (strings.Contains(l, "hash") || strings.Contains(l, "crack"))) || sc.field == fieldCommand && quiet(l) {
			continue
		}
		for p := 0; p < len(l); p++ {
			if !isQuote(l[p]) || l[p] == '`' {
				continue
			}
			e := p + 1
			for e < len(l) && (class[l[e]]&(cIdent|cSym) != 0 || l[e] == '+') {
				e++
			}
			if e >= len(l) || l[e] != l[p] && !(l[e] == '\\' && e+1 < len(l) && l[e+1] == l[p]) {
				continue
			}
			v := l[p+1 : e]
			if len(v) < 6 || !isAlnum(v[0]) || !isAlnum(v[len(v)-1]) && class[v[len(v)-1]]&cSym == 0 || strings.IndexAny(v, "$%*?^_") >= 0 || ordinary(v) || commonWord(v) || classesIn(v)&(cUpper|cLower) == 0 || hashAlgo(v) || hexOnly(v) || isUUID(v) || publicID(v) || e+1 < len(l) && strings.IndexByte(":=[(", l[e+1]) >= 0 || strings.Contains(v, phOpen) {
				continue
			}
			if camel(v) || sc.field == fieldProse && classesIn(v)&cDigit == 0 {
				continue
			}
			sc.add(at+p+1, at+e, "password", true)
			p = e
		}
	}
}

// camel reports whether v looks like the name of a class or function: words joined by capitals.
func camel(v string) bool {
	if !letters(v) || strings.IndexByte(v, '-') >= 0 {
		return false
	}
	n := 0
	for i := 1; i < len(v); i++ {
		if class[v[i]]&cUpper != 0 && class[v[i-1]]&cLower != 0 {
			n++
		}
	}
	return n > 0 && score(v) < 60 && !strangeWords(v)
}

// strangeWords reports whether v is two or more words joined in any way, VelourMongoose or
// Copper*Fox, none of which is a word of technical text.
func strangeWords(v string) bool {
	if len(v) < 8 || len(v) > 48 || class[v[0]]&(cUpper|cLower) == 0 {
		return false
	}
	words, letters := 0, 0
	for a := 0; a < len(v); {
		if class[v[a]]&(cUpper|cLower) == 0 {
			if class[v[a]]&(cDigit|cSym) == 0 && strings.IndexByte("-_+", v[a]) < 0 {
				return false
			}
			a++
			continue
		}
		b := a + 1
		for b < len(v) && class[v[b]]&cLower != 0 {
			b++
		}
		if b-a < 3 || ordinaryPart(v[a:b]) {
			return false
		}
		words++
		letters += b - a
		a = b
	}
	return words >= 2 && letters >= 8
}

// quiet reports commands whose quoted words are patterns and messages.
func quiet(l string) bool {
	l = strings.TrimLeft(l, " \t")
	for _, w := range [...]string{"git ", "gh ", "grep ", "rg ", "find ", "cd ", "ls ", "npm ", "npx ", "yarn ", "pnpm ", "cargo ", "go ", "pytest", "make ", "jest", "mvn ", "import ", "from ", "#", "//"} {
		if strings.HasPrefix(l, w) || w[len(w)-1] == ' ' && len(w) > 4 && strings.Contains(l, "| "+w) {
			return true
		}
	}
	return false
}
