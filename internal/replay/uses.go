package replay

import (
	"regexp"

	"github.com/jagp/omnilog/internal/lazy"
)

// Uses names what a command reads that a record cannot give back. It judges the command's
// text before anything runs, so that a failed replay cannot be excused afterwards.
var uses = []struct {
	what string
	re   func() *regexp.Regexp
}{
	{"network", lazy.Re(`(?m)(^|[;&|(\s])(curl|wget|ssh|scp|rsync|ping|nc|telnet|ftp|gh|aws|gcloud|az|kubectl|docker\s+(pull|push|login)|git\s+(-C\s+\S+\s+)?(clone|fetch|pull|push|ls-remote)|(python3?\s+-m\s+)?pip3?\s+(install|download)|uv\s+(add|sync|pip)|poetry\s+(add|install|update)|(npm|pnpm|yarn|bun)\s+(i|install|ci|add|update|audit|publish)|npx|go\s+(get|install)|cargo\s+(add|install|update|fetch|publish)|apt(-get)?\s+(install|update)|apk\s+add|brew\s+(install|update)|gem\s+install|bundle\s+install|composer\s+(install|require|update))(\s|$)`)},
	{"clock", lazy.Re(`(?m)(^|[;&|(\s` + "`" + `])(date|uptime)(\s|$|\)|` + "`" + `)|datetime\.(now|utcnow|today)|time\.time\(\)|Date\.now\(\)|new Date\(\)|strftime|SYSDATE|\$EPOCH(SECONDS|REALTIME)`)},
	{"random", lazy.Re(`\$RANDOM|\$\{RANDOM|\$SRANDOM|/dev/u?random|uuidgen|uuid[14]\(|openssl\s+rand|\bshuf\b|Math\.random|os\.urandom|secrets\.token|crypto\.random|Get-Random|New-Guid`)},
}

func Uses(command string) (out []string) {
	for _, u := range uses {
		if u.re().MatchString(command) {
			out = append(out, u.what)
		}
	}
	return
}
