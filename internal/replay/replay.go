// Package replay runs a recorded session again from its starting files and compares every
// file with the record. Commands are really run, not restored: that is the point. Only
// changes that no recorded command made (a person's edit, a tool that is not a command)
// are put in place from the log, and each of those is counted and named.
package replay

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/jagp/omnilog/internal/hook"
	"github.com/jagp/omnilog/internal/ledger"
	"github.com/jagp/omnilog/internal/store"
	"github.com/jagp/omnilog/internal/watch"
)

type Options struct {
	Records []*ledger.Record
	Store   store.Store
	Session string // the start of a session id; empty means the last one with a start
	Into    string // where to run; empty means the recorded project path
	Over    bool   // Into exists: keep its unwatched folders (.git, installed packages)
	Mask    []byte // this machine's key for secret fingerprints, if at hand
	Timeout time.Duration
	Trace   func(format string, a ...any)
}

type Step struct {
	Seq   int64    `json:"seq"`
	Agent string   `json:"agent"`
	Tool  string   `json:"tool"`
	What  string   `json:"what"`
	How   string   `json:"how"` // ran, written, applied, skipped
	Note  string   `json:"note,omitempty"`
	Uses  []string `json:"uses,omitempty"`
	// Differ lists files that no longer match the record after this step (first time only).
	Differ []string `json:"differ,omitempty"`
}

type Diff struct {
	Path string `json:"path"`
	Why  string `json:"why"`
}

type Result struct {
	Session string   `json:"session"`
	Project string   `json:"project"`
	OS      string   `json:"os"`
	Match   bool     `json:"match"`
	Files   int      `json:"files"`   // files compared at the end
	Changed int      `json:"changed"` // files the session changed
	Differ  []Diff   `json:"differ"`
	Ran     int      `json:"ran"`
	Written int      `json:"written"`
	Applied int      `json:"applied"` // changes taken from the log because nothing could be run
	Uses    []string `json:"uses"`    // network, clock, random: judged from the commands
	Loose   int      `json:"loose"`   // removed secrets that could be compared by place only
	Steps   []Step   `json:"steps"`
}

type want struct {
	hash, mode string
	big        bool
}

type player struct {
	Options
	project string
	sec     secrets
	expect  map[string]want
	began   map[string]want
	broken  map[string]bool
	behind  map[string]*exec.Cmd // background task id -> process
	bgCall  map[string]*exec.Cmd // call id -> process
	res     *Result
	cache   watch.Tree
}

func Run(o Options) (*Result, error) {
	if o.Trace == nil {
		o.Trace = func(string, ...any) {}
	}
	if o.Timeout == 0 {
		o.Timeout = 10 * time.Minute
	}
	start := -1
	for i, r := range o.Records {
		if r.Event != "session.start" || r.Info["tree"] == nil || !strings.HasPrefix(r.Session, o.Session) {
			continue
		}
		if start >= 0 && o.Records[start].Session == r.Session {
			continue // resumed: the first start is the starting point
		}
		start = i
		if o.Session != "" {
			break
		}
	}
	if start < 0 {
		return nil, errors.New("the log has no session start to replay from")
	}
	first := o.Records[start]
	p := &player{Options: o, sec: secrets{mask: o.Mask, value: map[string]string{}}, expect: map[string]want{}, began: map[string]want{},
		broken: map[string]bool{}, behind: map[string]*exec.Cmd{}, bgCall: map[string]*exec.Cmd{}, cache: watch.Tree{}}
	p.project, _ = first.Info["project"].(string)
	if p.Into == "" {
		p.Into = filepath.FromSlash(p.project)
	}
	p.Into, _ = filepath.Abs(p.Into)
	p.res = &Result{Session: first.Session, Project: p.project, OS: fmt.Sprint(first.Info["os"]), Differ: []Diff{}, Uses: []string{}}
	defer p.stopAll()

	if err := p.lay(first); err != nil {
		return nil, err
	}
	if err := p.play(o.Records[start+1:], first.Session); err != nil {
		return nil, err
	}
	p.finish()
	return p.res, nil
}

// lay puts the starting files in place.
func (p *player) lay(first *ledger.Record) error {
	tree, _ := first.Info["tree"].(map[string]any)
	h, _ := tree["$object"].(string)
	b, err := p.Store.Get(h)
	if err != nil {
		return fmt.Errorf("the list of starting files is %v", err)
	}
	base := watch.Decode(b)
	if kids, err := os.ReadDir(p.Into); err == nil && len(kids) > 0 && !p.Over {
		return fmt.Errorf("%s is not empty (use --over to replay on top of a clean checkout)", p.Into)
	}
	if err := os.MkdirAll(p.Into, 0o755); err != nil {
		return err
	}
	if p.Over {
		for path := range watch.Walk(p.Into, "") {
			if _, ok := base[path]; !ok {
				os.Remove(p.at(path))
			}
		}
	}
	for path, e := range base {
		p.expect[path] = want{e.Hash, e.Mode, e.Big}
		p.began[path] = p.expect[path]
		if e.Big {
			if _, err := os.Stat(p.at(path)); err != nil {
				return fmt.Errorf("%s was too large to keep, and is not in %s", path, p.Into)
			}
			continue
		}
		if err := p.put(path, e.Hash, e.Mode); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if e.Mode != "120000" {
			t := time.Unix(0, e.Mtime)
			os.Chtimes(p.at(path), t, t)
		}
	}
	// A repository that is not there gets a stand-in, so that `git diff` and friends work.
	if g, _ := first.Info["git"].(map[string]any); g != nil {
		if _, err := os.Stat(filepath.Join(p.Into, ".git")); err != nil {
			for _, a := range [][]string{{"init", "-q"}, {"add", "-A"}, {"-c", "user.name=omnilog", "-c", "user.email=omnilog@localhost", "commit", "-q", "--no-verify", "-m", "start of session"}} {
				c := exec.Command("git", a...)
				c.Dir = p.Into
				if c.Run() != nil {
					break
				}
			}
			p.res.Steps = append(p.res.Steps, Step{How: "applied", Tool: "git", What: "a new repository", Note: "the original history was not given (--over)"})
		}
	}
	return nil
}

func (p *player) at(path string) string {
	if filepath.IsAbs(path) || strings.HasPrefix(path, "/") {
		return filepath.FromSlash(p.move(path))
	}
	return filepath.Join(p.Into, filepath.FromSlash(path))
}

// move rewrites the recorded project path when the replay runs somewhere else.
func (p *player) move(s string) string {
	if p.project == "" || p.project == p.Into {
		return s
	}
	s = strings.ReplaceAll(s, p.project, p.Into)
	if runtime.GOOS == "windows" {
		s = strings.ReplaceAll(s, filepath.ToSlash(p.project), filepath.ToSlash(p.Into))
		s = strings.ReplaceAll(s, strings.ReplaceAll(p.project, `\`, `\\`), strings.ReplaceAll(p.Into, `\`, `\\`))
	}
	return s
}

func (p *player) back(b []byte) []byte {
	if p.project == "" || p.project == p.Into {
		return b
	}
	return bytes.ReplaceAll(b, []byte(p.Into), []byte(p.project))
}

func (p *player) contents(h string) ([]byte, error) {
	b, err := p.Store.Get(h)
	if err != nil {
		return nil, err
	}
	return []byte(p.move(string(p.sec.fill(b)))), nil
}

func (p *player) put(path, hash, mode string) error {
	b, err := p.contents(hash)
	if err != nil {
		return fmt.Errorf("stored contents are %w", err)
	}
	full := p.at(path)
	os.MkdirAll(filepath.Dir(full), 0o755)
	if fi, err := os.Lstat(full); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		os.Remove(full)
	}
	if mode == "120000" {
		os.Remove(full)
		return os.Symlink(string(b), full)
	}
	perm := os.FileMode(0o644)
	if mode == "100755" {
		perm = 0o755
	}
	if err := os.WriteFile(full, b, perm); err != nil {
		return err
	}
	if fi, err := os.Stat(full); err == nil && fi.Mode()&0o100 != perm&0o100 {
		os.Chmod(full, fi.Mode()&^0o111|perm&0o111)
	}
	return nil
}

// matches compares one file with what the record says it should be.
func (p *player) matches(path string, w want) (bool, string) {
	e, there := watch.One(p.at(path), path, func(_ string, raw []byte) (string, error) { return store.Sum(p.back(raw)), nil })
	switch {
	case w.hash == "" && !there:
		return true, ""
	case w.hash == "":
		return false, "exists, but should be gone"
	case !there:
		return false, "missing"
	case w.mode != "" && w.mode != e.Mode && runtime.GOOS != "windows":
		return false, "mode is " + e.Mode + ", was " + w.mode
	case e.Hash == w.hash:
		return true, ""
	case w.big || e.Big:
		return false, "contents differ"
	}
	rec, err := p.Store.Get(w.hash)
	if err != nil {
		return false, "recorded contents are " + err.Error()
	}
	var got []byte
	if e.Mode == "120000" {
		t, _ := os.Readlink(p.at(path))
		got = []byte(filepath.ToSlash(t))
	} else if got, err = os.ReadFile(p.at(path)); err != nil {
		return false, "unreadable"
	}
	if p.sec.same(rec, p.back(got)) {
		return true, ""
	}
	return false, "contents differ"
}

func (p *player) play(recs []*ledger.Record, session string) error {
	ends := map[string]*ledger.Record{}
	for _, r := range recs {
		if r.Event == "call.end" && r.Session == session {
			ends[r.Call] = r
		}
	}
	running := map[string]bool{}
	for _, r := range recs {
		if r.Session != session {
			if len(r.Files) > 0 {
				p.take(r, "made by another session")
			}
			continue
		}
		switch r.Event {
		case "session.end":
			// A later resume of the same session goes on from here.
			continue
		case "change":
			p.change(r)
		case "call.start":
			end := ends[r.Call]
			if end == nil {
				if w := what(r); r.Tool == "Bash" || r.Tool == "PowerShell" || hook.FileTools[r.Tool] {
					p.step(Step{Seq: r.Seq, Agent: r.Agent, Tool: r.Tool, What: w, How: "skipped", Note: "it was refused or never finished"})
				}
				continue
			}
			running[r.Call] = true
			p.do(r, end)
		case "call.end":
			if !running[r.Call] && r.Input != nil {
				p.do(r, r) // its start was never recorded
			}
			delete(running, r.Call)
			p.note(r.Files)
			if len(running) == 0 {
				p.compare(r)
			}
		}
	}
	return nil
}

func what(r *ledger.Record) string {
	in, _ := r.Input.(map[string]any)
	for _, k := range []string{"command", "file_path", "notebook_path"} {
		if s, ok := in[k].(string); ok {
			return s
		}
	}
	return ""
}

func (p *player) step(s Step) *Step {
	p.res.Steps = append(p.res.Steps, s)
	p.Trace("%5d  %-8s %-10s %s%s", s.Seq, s.How, s.Tool, strings.Join(strings.Fields(s.What), " "), s.Note)
	return &p.res.Steps[len(p.res.Steps)-1]
}

func (p *player) note(fs []ledger.File) {
	for _, f := range fs {
		w := want{f.After, f.Mode, f.Unstored}
		if f.After == "" {
			w.mode = ""
		}
		p.expect[f.Path] = w
	}
}

// take puts recorded changes in place that nothing in this replay will make.
func (p *player) take(r *ledger.Record, why string) {
	s := Step{Seq: r.Seq, Agent: r.Agent, Tool: r.Tool, What: fmt.Sprintf("%d file(s)", len(r.Files)), How: "applied", Note: why}
	for _, f := range r.Files {
		if f.After == "" {
			os.Remove(p.at(f.Path))
		} else if f.Unstored {
			s.Note += "; " + f.Path + " was too large to keep"
		} else if err := p.put(f.Path, f.After, f.Mode); err != nil {
			s.Note += "; " + f.Path + ": " + err.Error()
		}
	}
	p.res.Applied++
	p.note(r.Files)
	p.step(s)
}

func (p *player) change(r *ledger.Record) {
	bg := false
	for _, id := range r.Overlap {
		bg = bg || p.bgCall[id] != nil
	}
	if !bg {
		p.take(r, "changed by something outside the session")
		return
	}
	// A background command made this change once; give it time to make it again.
	p.note(r.Files)
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		ok := true
		for _, f := range r.Files {
			m, _ := p.matches(f.Path, p.expect[f.Path])
			ok = ok && m
		}
		if ok || time.Now().After(end) {
			break
		}
	}
	p.compare(r)
}

func (p *player) do(start, end *ledger.Record) {
	in, _ := start.Input.(map[string]any)
	s := Step{Seq: start.Seq, Agent: start.Agent, Tool: start.Tool, What: what(start)}
	switch {
	case start.Tool == "Bash" || start.Tool == "PowerShell":
		cmd, err := p.long(in["command"])
		if err != nil {
			s.How, s.Note = "skipped", err.Error()
			p.step(s)
			return
		}
		s.How, s.Uses = "ran", Uses(cmd)
		for _, u := range s.Uses {
			if !has(p.res.Uses, u) {
				p.res.Uses = append(p.res.Uses, u)
			}
		}
		p.res.Ran++
		s.Note = p.run(start, end, p.move(p.sec.text(cmd)))
		p.step(s)
	case hook.FileTools[start.Tool]:
		s.How = "written"
		p.res.Written++
		s.Note = p.write(start, end, in)
		p.step(s)
	case start.Tool == "KillShell" || start.Tool == "KillBash" || start.Tool == "TaskStop":
		for _, k := range []string{"shell_id", "task_id", "bash_id"} {
			if id, ok := in[k].(string); ok && p.behind[id] != nil {
				kill(p.behind[id])
			}
		}
	case len(end.Files) > 0:
		p.take(end, "this tool cannot be run again")
	}
}

func has(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// long reads a text that may have been moved out of the record.
func (p *player) long(v any) (string, error) {
	switch t := v.(type) {
	case string:
		return t, nil
	case map[string]any:
		if h, ok := t["$object"].(string); ok {
			b, err := p.Store.Get(h)
			if err != nil {
				return "", fmt.Errorf("the recorded text is %w", err)
			}
			return string(b), nil
		}
	}
	return "", errors.New("the record holds no command")
}

func (p *player) run(start, end *ledger.Record, command string) string {
	c := shell(start.Tool, command)
	c.Dir = filepath.FromSlash(p.move(start.Cwd))
	if _, err := os.Stat(c.Dir); err != nil {
		os.MkdirAll(c.Dir, 0o755)
	}
	c.Env = append(os.Environ(), "CLAUDECODE=1", "GIT_EDITOR=true", "CLAUDE_CODE_ENTRYPOINT=replay")
	group(c)
	in, _ := start.Input.(map[string]any)
	res, _ := end.Result.(map[string]any)
	if id, ok := res["backgroundTaskId"].(string); ok || in["run_in_background"] == true {
		if err := c.Start(); err != nil {
			return "could not start: " + err.Error()
		}
		p.behind[id], p.bgCall[start.Call] = c, c
		go c.Wait()
		return " (in the background)"
	}
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	c.WaitDelay = 2 * time.Second // a child left running must not hold the output open
	if err := c.Start(); err != nil {
		return "could not start: " + err.Error()
	}
	t := time.AfterFunc(p.Timeout, func() { kill(c) })
	err := c.Wait()
	t.Stop()
	// The recorded output may name values that the log hid and later commands use.
	if so, e := p.long(res["stdout"]); e == nil {
		p.sec.same([]byte(so), p.back(bytes.TrimRight(out.Bytes(), "\n")))
	}
	ok := err == nil || errors.Is(err, exec.ErrWaitDelay)
	if was := end.OK != nil && *end.OK; ok != was {
		tail := bytes.TrimSpace(out.Bytes())
		if len(tail) > 300 {
			tail = tail[len(tail)-300:]
		}
		if was {
			return fmt.Sprintf("  !! succeeded then, fails now (%v): %s", err, tail)
		}
		return "  !! failed then, succeeds now"
	}
	return ""
}

func shell(tool, command string) *exec.Cmd {
	if tool == "PowerShell" {
		for _, sh := range []string{"pwsh", "powershell"} {
			if p, err := exec.LookPath(sh); err == nil {
				return exec.Command(p, "-NoProfile", "-NonInteractive", "-Command", command)
			}
		}
	}
	if runtime.GOOS == "windows" { // not System32\bash.exe, which is WSL
		for _, p := range []string{os.Getenv("CLAUDE_CODE_GIT_BASH_PATH"), `C:\Program Files\Git\bin\bash.exe`} {
			if _, err := os.Stat(p); p != "" && err == nil {
				return exec.Command(p, "-c", command)
			}
		}
	}
	if p, err := exec.LookPath("bash"); err == nil {
		return exec.Command(p, "-c", command)
	}
	return exec.Command("sh", "-c", command)
}

// write does a file tool's work again.
func (p *player) write(start, end *ledger.Record, in map[string]any) string {
	name, _ := in["file_path"].(string)
	if name == "" {
		name, _ = in["notebook_path"].(string)
	}
	full := p.at(filepath.ToSlash(name))
	if !filepath.IsAbs(full) {
		full = filepath.Join(filepath.FromSlash(p.move(start.Cwd)), name)
	}
	note := ""
	for _, f := range end.Files {
		if same, _ := filepath.Abs(p.at(f.Path)); !sameFile(same, full) {
			// Something beside the tool (a formatter, say) changed this one at the same time.
			if len(end.Overlap) == 0 && len(start.Overlap) == 0 {
				p.put(f.Path, f.After, f.Mode)
				p.res.Applied++
				note += "  " + f.Path + " applied from the log"
			}
			continue
		}
		if ok, _ := p.matches(f.Path, want{f.Before, "", f.Unstored}); ok || start.Tool == "Write" || start.Tool == "NotebookEdit" {
			if err := p.put(f.Path, f.After, f.Mode); err != nil {
				return "  !! " + err.Error()
			}
			continue
		}
		if err := p.edit(full, in); err != nil {
			return "  !! " + err.Error()
		}
	}
	return note
}

func sameFile(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	x, e1 := filepath.EvalSymlinks(filepath.Dir(a))
	y, e2 := filepath.EvalSymlinks(filepath.Dir(b))
	return e1 == nil && e2 == nil && x == y && filepath.Base(a) == filepath.Base(b)
}

// edit applies an Edit to a file that is already different from the record.
func (p *player) edit(full string, in map[string]any) error {
	b, err := os.ReadFile(full)
	if err != nil {
		return errors.New("the file to edit is not there")
	}
	list, _ := in["edits"].([]any)
	if list == nil {
		list = []any{in}
	}
	for _, x := range list {
		m, _ := x.(map[string]any)
		from, e1 := p.long(m["old_string"])
		to, e2 := p.long(m["new_string"])
		if e1 != nil || e2 != nil {
			return errors.New("the edit's text is not in the log")
		}
		f, t := []byte(p.move(p.sec.text(from))), []byte(p.move(p.sec.text(to)))
		if !bytes.Contains(b, f) {
			return errors.New("the text to replace is not in the file")
		}
		n := 1
		if m["replace_all"] == true {
			n = -1
		}
		b = bytes.Replace(b, f, t, n)
	}
	return os.WriteFile(full, b, 0o644)
}

// compare notes files that stopped matching at this step.
func (p *player) compare(r *ledger.Record) {
	var now []string
	seen := map[string]bool{}
	look := func(path string) {
		if seen[path] || p.broken[path] {
			return
		}
		seen[path] = true
		if ok, why := p.matches(path, p.expect[path]); !ok {
			p.broken[path] = true
			now = append(now, path+": "+why)
		}
	}
	for _, f := range r.Files {
		look(f.Path)
	}
	// Files that the replay touched and the record did not.
	for path, e := range watch.Walk(p.Into, ".claude/.omnilog") {
		if o, ok := p.cache[path]; !ok || o.Mtime != e.Mtime || o.Size != e.Size {
			look(path)
		}
		p.cache[path] = e
	}
	sort.Strings(now)
	if len(now) > 0 && len(p.res.Steps) > 0 {
		s := &p.res.Steps[len(p.res.Steps)-1]
		s.Differ = append(s.Differ, now...)
		p.Trace("       ^ now differs: %s", strings.Join(now, "; "))
	}
}

func (p *player) finish() {
	p.stopAll()
	p.res.Loose = 0
	p.sec.loose = 0
	all := map[string]bool{}
	for path := range p.expect {
		all[path] = true
	}
	for path := range watch.Walk(p.Into, ".claude/.omnilog") {
		all[path] = true
	}
	for path := range all {
		w := p.expect[path]
		ok, why := p.matches(path, w)
		if w.hash != "" {
			p.res.Files++
		}
		if b := p.began[path]; b.hash != w.hash || (w.hash != "" && b.mode != w.mode) {
			p.res.Changed++
		}
		if !ok {
			p.res.Differ = append(p.res.Differ, Diff{path, why})
		}
	}
	sort.Slice(p.res.Differ, func(i, j int) bool { return p.res.Differ[i].Path < p.res.Differ[j].Path })
	p.res.Loose = p.sec.loose
	p.res.Match = len(p.res.Differ) == 0
}

func (p *player) stopAll() {
	for _, c := range p.bgCall {
		kill(c)
	}
}
