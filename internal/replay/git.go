package replay

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jagp/omnilog/internal/lazy"
	"github.com/jagp/omnilog/internal/ledger"
)

// made is a commit: its name and the second it carries.
type made struct {
	id string
	at int64
}

// recordedCommits are those the call made in the record, oldest first.
func recordedCommits(end *ledger.Record) (out []made) {
	l, _ := end.Info["commits"].([]any)
	for _, x := range l {
		c, _ := x.(map[string]any)
		id, _ := c["commit"].(string)
		at, err := strconv.ParseInt(fmt.Sprint(c["at"]), 10, 64)
		if f, ok := c["at"].(float64); ok {
			at, err = int64(f), nil
		}
		if err == nil && len(id) >= 40 {
			out = append(out, made{id, at})
		}
	}
	return
}

// gitDates gives git the time that the record has for a commit, because a commit's name
// depends on it.
func gitDates(start, end *ledger.Record) []string {
	at := when(start).Unix()
	if l := recordedCommits(end); len(l) > 0 {
		at = l[0].at
	}
	if at <= 0 {
		return nil
	}
	d := fmt.Sprintf("%d %s", at, time.Unix(at, 0).Format("-0700"))
	return []string{"GIT_AUTHOR_DATE=" + d, "GIT_COMMITTER_DATE=" + d}
}

// gitClock is shell text that gives each commit of one command its own recorded time. The
// environment can hold only one, and a command that commits twice may have crossed a second.
// It is empty when one time is enough.
func (p *player) gitClock(end *ledger.Record) string {
	l := recordedCommits(end)
	many := false
	for _, c := range l {
		many = many || c.at != l[0].at
	}
	if !many {
		return ""
	}
	f, err := os.CreateTemp("", "omnilog-dates-")
	if err != nil {
		return ""
	}
	defer f.Close()
	for _, c := range l {
		fmt.Fprintf(f, "%d %s\n", c.at, time.Unix(c.at, 0).Format("-0700"))
	}
	q := "'" + strings.ReplaceAll(filepath.ToSlash(f.Name()), "'", `'\''`) + "'"
	// After each git command that moved HEAD to a new commit, the next time comes up.
	return `git() { local d a b r; read -r d <` + q + `; a=$(command git rev-parse -q --verify HEAD 2>/dev/null); ` +
		`GIT_AUTHOR_DATE="$d" GIT_COMMITTER_DATE="$d" command git "$@"; r=$?; ` +
		`b=$(command git log -1 --format=%ct 2>/dev/null); ` +
		`if [ "$a" != "$(command git rev-parse -q --verify HEAD 2>/dev/null)" ] && [ "$b" = "${d%% *}" ] && [ "$(wc -l <` + q + `)" -gt 1 ]; then ` +
		`d=$(tail -n +2 ` + q + `); printf '%s\n' "$d" >` + q + `; fi; return $r; }; export -f git; `
}

func (p *player) reflog() string { return filepath.Join(p.Into, ".git", "logs", "HEAD") }

func (p *player) reflogSize() int64 {
	if st, err := os.Stat(p.reflog()); err == nil {
		return st.Size()
	}
	return 0
}

// pair notes which commit of this replay stands for which one of the record. They differ
// when a commit was signed, or holds a removed secret.
func (p *player) pair(end *ledger.Record, since int64) {
	rec := recordedCommits(end)
	f, err := os.Open(p.reflog())
	if err != nil || len(rec) == 0 {
		return
	}
	defer f.Close()
	f.Seek(since, io.SeekStart)
	b, _ := io.ReadAll(f)
	var now []string
	for _, l := range strings.Split(string(b), "\n") {
		who, why, ok := strings.Cut(l, "\t")
		w := strings.Fields(who)
		if !ok || len(w) < 5 || strings.HasPrefix(why, "checkout:") || strings.HasPrefix(why, "reset:") || strings.HasPrefix(why, "clone:") || strings.Contains(why, ": Fast-forward") {
			continue
		}
		now = append(now, w[1])
	}
	if len(now) != len(rec) {
		return
	}
	for i, c := range rec {
		if c.id != now[i] {
			if p.commit == nil {
				p.commit = map[string]string{}
			}
			p.commit[c.id] = now[i]
		}
	}
}

var hexName = lazy.Re(`\b[0-9a-f]{7,40}\b`)

// renamed puts this replay's commit names into a command that uses the recorded ones.
func (p *player) renamed(cmd string) string {
	if len(p.commit) == 0 {
		return cmd
	}
	return hexName().ReplaceAllStringFunc(cmd, func(h string) string {
		for then, now := range p.commit {
			if strings.HasPrefix(then, h) {
				return now[:len(h)]
			}
		}
		return h
	})
}

// fromHistory finds the values that the log removed from the starting files in the
// repository's own history, which holds the same files whole. A value without the recorded
// fingerprint is used too, when all the rest of its file is equal, but what holds it is
// then listed as not checked. Without this, a word in a program that only looked like a secret
// would leave the program changed.
func (p *player) fromHistory(recs map[string][]byte) {
	if len(recs) == 0 || p.Mask == nil {
		return
	}
	if _, err := os.Stat(filepath.Join(p.Into, ".git")); err != nil {
		return
	}
	var in bytes.Buffer
	var order []string
	for path := range recs {
		if !strings.Contains(path, "\n") {
			order = append(order, path)
			fmt.Fprintf(&in, "HEAD:%s\n", path)
		}
	}
	p.sec.trust = true
	defer func() { p.sec.trust = false }()
	c := exec.Command("git", "cat-file", "--batch")
	c.Dir, c.Stdin = p.Into, &in
	out, err := c.StdoutPipe()
	if err != nil || c.Start() != nil {
		return
	}
	r := bufio.NewReader(out)
	for _, path := range order {
		l, err := r.ReadString('\n')
		if err != nil {
			break
		}
		f := strings.Fields(l)
		if len(f) != 3 || f[1] != "blob" {
			if strings.HasSuffix(l, " missing\n") {
				continue
			}
			break
		}
		n, _ := strconv.Atoi(f[2])
		b := make([]byte, n+1)
		if _, err := io.ReadFull(r, b); err != nil {
			break
		}
		b = b[:n]
		if !p.sec.same(recs[path], b) {
			p.sec.same(recs[path], crlf(b)) // a checkout that turns line ends
		}
	}
	c.Process.Kill()
	c.Wait()
	p.sec.loose = 0
}
