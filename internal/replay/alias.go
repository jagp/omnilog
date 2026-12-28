package replay

import (
	"github.com/jagp/omnilog/internal/lazy"
	"strings"
)

// alias holds names that a machine hands out by chance, a process number or a temporary
// folder, which a session read in one command's output and wrote into a later command.
type alias struct {
	pid, tmp map[string]string // the record's -> this replay's
}

var (
	outWord = lazy.Re("[^\\s\"'`(),;=\\[\\]]+")
	pidWord = lazy.Re(`^[1-9][0-9]{0,6}$`)
	tmpWord = lazy.Re(`^(/private)?(/tmp|/var/tmp|/var/folders)/[^\s:]+$`)
	// Where a number in a command is a process.
	pidPlace = lazy.Re(`(\b(?:kill|pkill|wait|renice|taskkill|pgrep|ps|lsof|strace|pidstat|pwdx)\b[^;|&\n]*|--pid[= ]|/proc/)`)
	number   = lazy.Re(`\b[1-9][0-9]*\b`)
	digits   = lazy.Re(`[0-9]+`)
)

// learn compares what a command printed then and now, word by word.
func (a *alias) learn(then, now string) {
	if then == now || len(then) > 1<<16 || len(now) > 1<<16 {
		return
	}
	l1, l2 := strings.Split(then, "\n"), strings.Split(now, "\n")
	if len(l1) != len(l2) {
		l1, l2 = alike(l1, l2)
	}
	for i := range l1 {
		w1, w2 := outWord().FindAllString(l1[i], -1), outWord().FindAllString(l2[i], -1)
		if len(w1) != len(w2) {
			continue
		}
		for k := range w1 {
			x, y := w1[k], w2[k]
			if x == y {
				continue
			}
			if a.pid == nil {
				a.pid, a.tmp = map[string]string{}, map[string]string{}
			}
			switch {
			case pidWord().MatchString(x) && pidWord().MatchString(y):
				a.pid[x] = y
			case tmpWord().MatchString(x) && tmpWord().MatchString(y):
				a.tmp[x] = y
			}
		}
	}
}

// alike pairs the lines that are the same but for their numbers, where there is only one
// of a kind: a list of processes has other processes in it here.
func alike(l1, l2 []string) (a, b []string) {
	kinds := func(ls []string) map[string][]string {
		out := map[string][]string{}
		for _, l := range ls {
			k := strings.Join(strings.Fields(digits().ReplaceAllString(l, "#")), " ")
			out[k] = append(out[k], l)
		}
		return out
	}
	k1, k2 := kinds(l1), kinds(l2)
	for k, x := range k1 {
		if y := k2[k]; len(x) == 1 && len(y) == 1 {
			a, b = append(a, x[0]), append(b, y[0])
		}
	}
	return
}

// put writes this replay's names into a command that says the recorded ones.
func (a *alias) put(cmd string) string {
	for then, now := range a.tmp {
		cmd = strings.ReplaceAll(cmd, then, now)
	}
	if len(a.pid) == 0 {
		return cmd
	}
	swap := func(s string) string {
		return number().ReplaceAllStringFunc(s, func(n string) string {
			if now, ok := a.pid[n]; ok {
				return now
			}
			return n
		})
	}
	var b strings.Builder
	at := 0
	for _, m := range pidPlace().FindAllStringIndex(cmd, -1) {
		if m[0] < at {
			continue
		}
		end := m[1]
		if strings.HasSuffix(cmd[m[0]:end], "/proc/") || strings.HasPrefix(cmd[m[0]:end], "--pid") {
			for end < len(cmd) && cmd[end] >= '0' && cmd[end] <= '9' {
				end++
			}
		}
		b.WriteString(cmd[at:m[0]])
		b.WriteString(swap(cmd[m[0]:end]))
		at = end
	}
	b.WriteString(cmd[at:])
	return b.String()
}
