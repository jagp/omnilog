package replay

import (
	"bytes"
	"errors"
	"fmt"
	"github.com/jagp/omnilog/internal/lazy"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/jagp/omnilog/internal/ledger"
)

// job is one command of the session, running again.
type job struct {
	cmd    *exec.Cmd
	call   string
	task   string // Claude Code's name for a command in the background
	behind bool   // the session went on without waiting for it
	leaves bool   // it may leave a process behind, as `server &` does
	began  time.Time
	rec    time.Time // when it began in the record
	end    *ledger.Record
	step   Step
	out    bytes.Buffer
	done   chan struct{}
	err    error
	reflog int64 // size of git's history before it ran
}

func (j *job) ended() bool {
	select {
	case <-j.done:
		return true
	default:
		return false
	}
}

func anyAlive(m map[string]*job) bool {
	for _, j := range m {
		if j != nil && !j.ended() {
			return true
		}
	}
	return false
}

// anyBehind says that a command the session did not wait for is still running.
func (p *player) anyBehind() bool {
	for _, j := range p.jobs {
		if j.behind && !j.ended() || j.leaves && alive(j.cmd) {
			return true
		}
	}
	return false
}

func (p *player) stopAll() {
	for _, j := range p.jobs {
		if j.behind && !j.ended() || j.leaves && alive(j.cmd) {
			kill(j.cmd)
			if j.behind {
				<-j.done
			}
		}
	}
}

// Places that Claude Code makes for a session before any command uses them.
var ownDirs = lazy.Re(`(/private)?/tmp/claude-[0-9]+/[^\s'"$;|&<>()]*?/(scratchpad|tasks)\b`)

// A single & that is not part of && or a redirection.
var ampersand = lazy.Re(`(^|[^&>|<\\])&($|[^&>0-9])`)

func (p *player) run(start, end *ledger.Record, command string, s Step) *job {
	for _, d := range ownDirs().FindAllString(command, -1) {
		os.MkdirAll(d, 0o700)
	}
	text := p.alias.put(p.renamed(command))
	if start.Tool == "Bash" {
		text = p.gitClock(end) + text
	}
	c := p.shell(start.Tool, text)
	c.Dir = filepath.FromSlash(p.move(p.sec.text(start.Cwd)))
	if _, err := os.Stat(c.Dir); err != nil {
		os.MkdirAll(c.Dir, 0o755)
	}
	c.Env = append(append([]string{}, p.env...), gitDates(start, end)...)
	group(c)
	in, _ := start.Input.(map[string]any)
	res, _ := end.Result.(map[string]any)
	p.own.show(start)
	j := &job{cmd: c, call: start.Call, end: end, step: s, began: time.Now(), rec: when(start), done: make(chan struct{}), reflog: p.reflogSize()}
	j.task, j.behind = res["backgroundTaskId"].(string)
	j.behind = j.behind || in["run_in_background"] == true && end.OK != nil && *end.OK
	j.leaves = ampersand().MatchString(command)
	limit := p.Timeout
	var task *os.File
	if j.behind {
		limit = 24 * time.Hour
		if task = p.taskFile(end); task != nil {
			c.Stdout, c.Stderr = task, task
		}
	} else {
		c.Stdout, c.Stderr = &j.out, &j.out
		c.WaitDelay = 2 * time.Second // a child left running must not hold the output open
		if t := timedOut(end); t > 0 {
			limit = t
		}
	}
	if err := c.Start(); err != nil {
		j.err = err
		close(j.done)
		return j
	}
	p.jobs = append(p.jobs, j)
	go func() {
		t := time.AfterFunc(limit, func() { kill(c) })
		j.err = c.Wait()
		t.Stop()
		if task != nil {
			if c.ProcessState != nil && c.ProcessState.Exited() { // as Claude Code notes it there
				fmt.Fprintf(task, "\n[exited with code %d]\n", c.ProcessState.ExitCode())
			}
			task.Close()
		}
		close(j.done)
	}()
	return j
}

// join waits for a command and says how its end compares with the record.
func (p *player) join(j *job) {
	j.step.From = float64(j.began.UnixMilli()) / 1000
	if j.behind {
		// A long command may have been moved there only after a while.
		select {
		case <-j.done:
		case <-time.After(when(j.end).Sub(j.rec) - time.Since(j.began)):
		}
		j.step.Note = "  (in the background)"
		p.step(j.step)
		return
	}
	<-j.done
	j.step.To = float64(time.Now().UnixMilli()) / 1000
	p.pair(j.end, j.reflog)
	res, _ := j.end.Result.(map[string]any)
	// The recorded output may name values that the log hid and later commands use.
	if so, e := p.long(res["stdout"]); e == nil {
		now := p.back(bytes.TrimRight(j.out.Bytes(), "\n"))
		p.sec.same([]byte(so), now)
		p.alias.learn(strings.TrimRight(so, "\n"), string(now))
	}
	// Claude Code keeps a long output in a file, and later commands may read it there.
	if f, _ := res["persistedOutputPath"].(string); filepath.IsAbs(f) {
		if _, err := os.Lstat(f); err != nil {
			os.MkdirAll(filepath.Dir(f), 0o700)
			os.WriteFile(f, j.out.Bytes(), 0o600)
		}
	}
	ok := j.err == nil || errors.Is(j.err, exec.ErrWaitDelay)
	if s, _ := res["returnCodeInterpretation"].(string); s != "" {
		ok = true // such as grep's 1 for "nothing found"
	}
	if was := j.end.OK != nil && *j.end.OK; ok != was {
		tail := bytes.TrimSpace(j.out.Bytes())
		if len(tail) > 300 {
			tail = tail[len(tail)-300:]
		}
		if was {
			j.step.Note = fmt.Sprintf("  !! succeeded then, fails now (%v): %s", j.err, tail)
		} else {
			j.step.Note = "  !! failed then, succeeds now"
		}
	}
	p.step(j.step)
}

// shell runs a command as Claude Code did: after its own set-up of the shell, which holds
// the person's aliases and replaces grep and find.
func (p *player) shell(tool, command string) *exec.Cmd {
	if p.setup == "" || tool != "Bash" {
		return shell(tool, command)
	}
	q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'" }
	return shell(tool, "source "+q(filepath.ToSlash(p.setup))+" 2>/dev/null || true && { shopt -u extglob failglob 2>/dev/null || true; } && eval "+q(command))
}

var ownTool = lazy.Re(`-x (/\S+/claude(?:\.exe)?) `)

// setShell puts the recorded set-up of the shell in a file.
func (p *player) setShell(recs []*ledger.Record, session string) {
	for _, r := range recs {
		if r.Session != session || r.Info["shell"] == nil {
			continue
		}
		t, err := p.long(r.Info["shell"])
		if err != nil {
			return
		}
		f, err := os.CreateTemp("", "omnilog-shell-*.sh")
		if err != nil {
			return
		}
		f.WriteString(p.move(p.sec.text(t)))
		f.Close()
		p.setup = f.Name()
		if m := ownTool().FindAllStringSubmatch(t, -1); m != nil {
			for _, x := range m {
				if _, err := os.Stat(x[1]); err == nil {
					return
				}
			}
			p.step(Step{Seq: r.Seq, Tool: "shell", How: "missing", What: m[0][1], Note: "  Claude Code's own grep and find are not here; the system's print and skip other files"})
		}
		return
	}
}

var limitText = lazy.Re(`(?i)timed out after ([0-9.]+) ?(ms|s|m)`)

// timedOut is the limit that ended a command in the record, if one did.
func timedOut(end *ledger.Record) time.Duration {
	res, _ := end.Result.(map[string]any)
	t, _ := res["error"].(string)
	if end.OK == nil || *end.OK || t == "" {
		return 0
	}
	if m := limitText().FindStringSubmatch(t); m != nil {
		if d, err := time.ParseDuration(m[1] + m[2]); err == nil {
			return d
		}
	}
	return 0
}

// taskFile opens the file in which Claude Code collects a background command's output.
func (p *player) taskFile(end *ledger.Record) *os.File {
	res, _ := end.Result.(map[string]any)
	for _, k := range []string{"outputFile", "output_file", "backgroundOutputPath", "outputPath"} {
		if f, _ := res[k].(string); filepath.IsAbs(f) {
			os.MkdirAll(filepath.Dir(f), 0o700)
			if h, err := os.OpenFile(f, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err == nil {
				return h
			}
		}
	}
	return nil
}

// pace keeps the recorded distance to a command that was started and left running, for as
// long as a program may need to start: then, the model's thinking time was enough for a
// server to come up.
func (p *player) pace(r *ledger.Record) {
	const most = 15 * time.Second
	for _, j := range p.jobs {
		if j.behind && !j.ended() || j.leaves && alive(j.cmd) {
			if d := min(when(r).Sub(j.rec), most) - time.Since(j.began); d > 0 {
				time.Sleep(d)
			}
		}
	}
	// Python trusts its compiled copy when the source has the same size and the same time
	// in whole seconds. A person or a model never edits that fast; a replay would.
	for p.pySec > 0 && time.Now().Unix() <= p.pySec && p.pySec-time.Now().Unix() < 2 {
		time.Sleep(20 * time.Millisecond)
	}
}

// settle waits until the files are as recorded, while a command in the background may still
// be writing them. r is nil at the end of the session.
func (p *player) settle(fs []ledger.File, r *ledger.Record) bool {
	limit := time.Now().Add(30 * time.Second)
	if r != nil {
		for _, j := range p.jobs {
			if j.behind && !j.ended() || j.leaves && alive(j.cmd) {
				if t := j.began.Add(when(r).Sub(j.rec) + 30*time.Second); t.After(limit) {
					limit = t
				}
			}
		}
	}
	// Give up earlier when the files that differ have not moved for a while, though the
	// time at which they were complete in the record has passed.
	due, calm, was := limit.Add(-30*time.Second), time.Now(), ""
	for {
		now := ""
		for _, f := range fs {
			if st, err := os.Lstat(p.at(f.Path)); err == nil {
				now += fmt.Sprint(st.Size(), st.ModTime().UnixNano(), ";")
			} else {
				now += "-;"
			}
		}
		if now != was || time.Now().Before(due) {
			was, calm = now, time.Now()
		}
		last := !p.anyBehind() || time.Now().After(limit) || time.Since(calm) > 5*time.Second
		ok := true
		for _, f := range fs {
			if p.broken[f.Path] {
				continue
			}
			m, _ := p.matches(f.Path, p.expect[f.Path])
			ok = ok && m
		}
		if ok || last {
			return ok
		}
		time.Sleep(30 * time.Millisecond)
	}
}

// waitFor lets a background command end where the session had waited for its end.
func (p *player) waitFor(r *ledger.Record) {
	res, _ := r.Result.(map[string]any)
	task, _ := res["task"].(map[string]any)
	id, _ := task["task_id"].(string)
	st, _ := task["status"].(string)
	if id == "" {
		st, _ = res["status"].(string)
		id, _ = res["shellId"].(string)
	}
	if st != "completed" && st != "failed" {
		return
	}
	for _, j := range p.jobs {
		if j.task != "" && j.task == id {
			select {
			case <-j.done:
			case <-time.After(p.Timeout):
			}
		}
	}
}

// Names that change what common commands do. Where the record has none, neither has the
// replay.
var steering = lazy.Re(`^(LANG|LANGUAGE|LC_.*|TZ|CI|NODE_ENV|NODE_PATH|NODE_OPTIONS|PYTHON.*|GOFLAGS|RUSTFLAGS|MAKEFLAGS|CFLAGS|CXXFLAGS|LDFLAGS|SOURCE_DATE_EPOCH|NO_COLOR|FORCE_COLOR)$`)

// setEnv makes the environment for the commands: this machine's, with what the record
// knows of the session's put over it.
func (p *player) setEnv(first *ledger.Record) {
	env := map[string]string{}
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok && k != "" {
			env[k] = v
		}
	}
	then, known := first.Info["env"].(map[string]any)
	if known && first.Info["os"] == runtime.GOOS {
		for k := range env {
			if steering().MatchString(k) {
				delete(env, k)
			}
		}
		for k, v := range then {
			v, ok := v.(string)
			if !ok {
				continue
			}
			v = p.move(p.sec.text(v))
			switch k {
			case "HOME":
				if _, err := os.Stat(v); err != nil {
					continue
				}
			case "TMPDIR":
				if os.MkdirAll(v, 0o1777) != nil {
					continue
				}
			case "PATH":
				if now := env[k]; now != "" && now != v {
					v += string(os.PathListSeparator) + now
				}
			}
			env[k] = v
		}
	}
	env["CLAUDECODE"], env["GIT_EDITOR"], env["CLAUDE_CODE_ENTRYPOINT"] = "1", "true", "replay"
	// Commits: no private key is at hand to sign them, and somebody has to be their author.
	n, _ := strconv.Atoi(env["GIT_CONFIG_COUNT"])
	set := func(k, v string) {
		env["GIT_CONFIG_KEY_"+strconv.Itoa(n)], env["GIT_CONFIG_VALUE_"+strconv.Itoa(n)] = k, v
		n++
		env["GIT_CONFIG_COUNT"] = strconv.Itoa(n)
	}
	set("commit.gpgsign", "false")
	set("tag.gpgsign", "false")
	c := exec.Command("git", "config", "user.email")
	c.Dir = p.Into
	if err := c.Run(); err != nil && !errors.Is(err, exec.ErrNotFound) {
		set("user.name", "omnilog replay")
		set("user.email", "replay@localhost")
	}
	p.env = nil
	for k, v := range env {
		p.env = append(p.env, k+"="+v)
	}
}
