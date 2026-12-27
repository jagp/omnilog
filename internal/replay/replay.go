// Package replay runs a recorded session again from its starting files and compares every
// file with the record. Commands are really run, not restored: that is the point. Only
// changes that no recorded command made (a person's edit, a tool that is not a command)
// are put in place from the log, and each of those is counted and named.
package replay

import (
	"bytes"
	"encoding/json"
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
	Known   []byte // text that may hold the values of removed secrets, if somebody has it
	Hidden  bool   // the log was kept in the project, in .claude/.omnilog
	Log     string // the log's file, when it is at hand
	Trace   func(format string, a ...any)
}

type Step struct {
	Seq   int64    `json:"seq"`
	Agent string   `json:"agent"`
	Tool  string   `json:"tool"`
	What  string   `json:"what"`
	How   string   `json:"how"`            // ran, written, applied, skipped, missing
	From  float64  `json:"from,omitempty"` // when the command ran, in unix seconds
	To    float64  `json:"to,omitempty"`
	Note  string   `json:"note,omitempty"`
	Uses  []string `json:"uses,omitempty"`
	// Differ lists files that no longer match the record after this step (first time only).
	Differ []string `json:"differ,omitempty"`
}

type Diff struct {
	Path string `json:"path"`
	Why  string `json:"why"`
	Got  string `json:"got,omitempty"` // sha256 of what this replay made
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
	Unsure  []Diff   `json:"unsure"`  // the files that hold those
	Steps   []Step   `json:"steps"`
}

type want struct {
	hash, mode string
	big        bool
	unread     bool // it was there, but omnilog could not read it
}

type player struct {
	Options
	project string
	env     []string
	sec     secrets
	expect  map[string]want
	began   map[string]want
	broken  map[string]bool
	jobs    []*job
	res     *Result
	cache   watch.Tree
	commit  map[string]string                 // recorded commit -> this replay's
	touched map[string]map[string]ledger.File // call -> files that changed between its two records
	setup   string                            // file with the shell's set-up
	own     *ownFolder
	alias   alias
	pySec   int64 // the latest second in which a Python source changed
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
	p := &player{Options: o, sec: secrets{mask: o.Mask, value: map[string]string{}, form: forms(o.Records)}, expect: map[string]want{}, began: map[string]want{},
		broken: map[string]bool{}, cache: watch.Tree{}}
	p.sec.learn(o.Known)
	p.project, _ = first.Info["project"].(string)
	if p.Into == "" {
		p.Into = filepath.FromSlash(p.project)
	}
	p.Into, _ = filepath.Abs(p.Into)
	p.res = &Result{Session: first.Session, Project: p.project, OS: fmt.Sprint(first.Info["os"]), Differ: []Diff{}, Unsure: []Diff{}, Uses: []string{}}
	defer p.stopAll()

	if err := p.lay(first); err != nil {
		return nil, err
	}
	p.setShell(o.Records[start+1:], first.Session)
	defer func() { os.Remove(p.setup) }()
	if err := p.play(o.Records[start+1:], first.Session); err != nil {
		return nil, err
	}
	p.finish()
	return p.res, nil
}

// forms collects what the record says of how the removed secrets looked.
func forms(recs []*ledger.Record) map[string]string {
	out := map[string]string{}
	for _, r := range recs {
		if len(r.Secrets) == 0 {
			continue
		}
		b, _ := json.Marshal(r.Secrets)
		var hs []struct{ ID, Form string }
		json.Unmarshal(b, &hs)
		for _, h := range hs {
			if h.Form != "" {
				out[h.ID] = h.Form
			}
		}
	}
	return out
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
	names := make([]string, 0, len(base))
	for path := range base {
		names = append(names, path)
	}
	sort.Strings(names) // the same order each time: a folder may list its files as they were made
	if p.Over {
		// The checkout may still hold what the log left out: a value with the right
		// fingerprint is used instead of a stand-in.
		ask := map[string][]byte{}
		for _, path := range names {
			if e := base[path]; !e.Big && e.Mode != "120000" && p.Mask != nil {
				if rec, err := p.Store.Get(e.Hash); err == nil && bytes.Contains(rec, []byte("[[omnilog:")) {
					if b, err := os.ReadFile(p.at(path)); err != nil || !p.sec.same(rec, b) {
						ask[path] = rec
					}
				}
			}
		}
		p.fromHistory(ask)
		for path := range watch.Walk(p.Into, ".claude/.omnilog") {
			if _, ok := base[path]; !ok {
				os.Remove(p.at(path))
			}
		}
	}
	for _, path := range names {
		e := base[path]
		p.expect[path] = want{e.Hash, e.Mode, e.Big, false}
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
	empty, _ := first.Info["empty"].([]any)
	for _, d := range empty {
		if d, ok := d.(string); ok {
			os.MkdirAll(p.at(d), 0o755)
		}
	}
	if d := filepath.Join(p.Into, ".claude", ".omnilog"); p.Hidden {
		// Commands that list the project saw the log's folder.
		if _, err := os.Stat(d); err != nil && os.MkdirAll(d, 0o700) == nil {
			os.WriteFile(filepath.Join(d, ".gitignore"), []byte("*\n"), 0o600)
			p.own = openOwn(p.Log, d)
		}
	}
	p.setEnv(first)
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
		} else {
			// The files are new to the index; without this, git's inner commands take each
			// one for modified.
			c := exec.Command("git", "update-index", "-q", "--refresh")
			c.Dir = p.Into
			c.Run()
		}
	}
	return nil
}

func (p *player) at(path string) string {
	if strings.Contains(path, "[[omnilog:") { // a name that held a secret, or looked like one
		if f := p.sec.text(path); f != path {
			path = p.nameLike(path, f)
		}
	}
	if filepath.IsAbs(path) || strings.HasPrefix(path, "/") {
		return filepath.FromSlash(p.move(path))
	}
	return filepath.Join(p.Into, filepath.FromSlash(path))
}

// nameLike finds the file in this replay that has a recorded name with a placeholder.
func (p *player) nameLike(path, filled string) string {
	if strings.HasPrefix(path, "/") || p.sec.mask == nil {
		return filled
	}
	if _, err := os.Lstat(filepath.Join(p.Into, filepath.FromSlash(filled))); err == nil {
		return filled
	}
	for name := range watch.Walk(p.Into, ".claude/.omnilog") {
		before := p.sec.loose
		if p.sec.same([]byte(path), []byte(name)) && p.sec.loose == before {
			return name
		}
		p.sec.loose = before
	}
	return filled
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
	case w.unread:
		p.sec.loose++ // counted among what could not be checked
		return true, ""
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
	p.touched = map[string]map[string]ledger.File{}
	open := map[string]bool{}
	for _, r := range recs {
		if r.Event == "call.start" && r.Session == session {
			open[r.Call] = true
			p.touched[r.Call] = map[string]ledger.File{}
		}
		for id := range open {
			for _, f := range r.Files {
				p.touched[id][f.Path] = f
			}
		}
		if r.Event == "call.end" {
			delete(open, r.Call)
		}
	}
	running := map[string]*job{}
	var began, beganRec time.Time // when the calls that run now started, here and then
	for _, r := range recs {
		if r.Event == "session.start" || (r.Event == "log.files" || r.Event == "log.break") && r.Session == session {
			p.catchUp(r)
			continue
		}
		if r.Session != session {
			if len(r.Files) > 0 {
				p.take(r, "made by another session")
			}
			continue
		}
		switch r.Event {
		case "change":
			// What calls still running have done so far is not put in place: they do it.
			mine := false
			for _, id := range r.Overlap {
				_, ok := running[id]
				mine = mine || ok
			}
			if mine {
				p.note(r.Files)
			} else {
				p.change(r)
			}
		case "call.start":
			end := ends[r.Call]
			if end == nil {
				if w := what(r); r.Tool == "Bash" || r.Tool == "PowerShell" || hook.FileTools[r.Tool] {
					p.step(Step{Seq: r.Seq, Agent: r.Agent, Tool: r.Tool, What: w, How: "skipped", Note: "  it was refused or never finished"})
				}
				continue
			}
			if !replayed(r.Tool) && len(end.Files) == 0 {
				continue
			}
			// Calls that ran at the same time run at the same time again, each as long
			// after the first as it was then. An end that was recorded before this start
			// has already been waited for, so what came before stays before.
			if len(running) == 0 {
				began, beganRec = time.Now(), when(r)
			} else {
				for at := began.Add(when(r).Sub(beganRec)); time.Now().Before(at) && anyAlive(running); {
					time.Sleep(5 * time.Millisecond)
				}
			}
			running[r.Call] = p.do(r, end)
		case "call.end":
			j, ok := running[r.Call]
			if !ok && r.Input != nil {
				j = p.do(r, r) // its start was never recorded
			}
			delete(running, r.Call)
			if j != nil {
				p.join(j)
			}
			p.note(r.Files)
			if r.Tool == "TaskOutput" || r.Tool == "BashOutput" {
				p.waitFor(r)
			}
			if len(running) == 0 {
				if p.anyBehind() {
					p.settle(r.Files, r)
				}
				p.compare(r)
			}
		}
	}
	return nil
}

func replayed(tool string) bool {
	switch tool {
	case "Bash", "PowerShell", "KillShell", "KillBash", "TaskStop":
		return true
	}
	return hook.FileTools[tool]
}

func when(r *ledger.Record) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, r.TS)
	return t
}

// catchUp makes the changes that happened while no session was watching: a later start of
// a session holds the whole list of files as it found them.
func (p *player) catchUp(r *ledger.Record) {
	tree, _ := r.Info["tree"].(map[string]any)
	h, _ := tree["$object"].(string)
	if pr, ok := r.Info["project"].(string); ok && pr != p.project || h == "" {
		return
	}
	b, err := p.Store.Get(h)
	if err != nil {
		return
	}
	now := watch.Decode(b)
	c := &ledger.Record{Seq: r.Seq, Agent: r.Agent}
	for path, e := range now {
		if w := p.expect[path]; w.hash != e.Hash || w.mode != e.Mode {
			c.Files = append(c.Files, ledger.File{Path: path, Before: w.hash, After: e.Hash, Mode: e.Mode, Unstored: e.Big})
		}
	}
	for path, w := range p.expect {
		if _, ok := now[path]; !ok && w.hash != "" && !strings.HasPrefix(path, "/") && !filepath.IsAbs(path) {
			c.Files = append(c.Files, ledger.File{Path: path, Before: w.hash})
		}
	}
	if len(c.Files) > 0 {
		sort.Slice(c.Files, func(i, j int) bool { return c.Files[i].Path < c.Files[j].Path })
		p.take(c, "changed while no session was running")
	}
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
		w := want{f.After, f.Mode, f.Unstored, f.Unread}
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
		if f.Unread {
			s.Note += "; " + f.Path + " could not be read then"
		} else if f.After == "" {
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
	// A command that ran in the background made this change, or may have. The replay runs it
	// too, so its result has to stand: putting the recorded one over it would hide a
	// difference.
	ours := false
	for _, j := range p.jobs {
		ours = ours || has(r.Overlap, j.call)
	}
	if ours || p.anyBehind() {
		p.note(r.Files)
		if p.settle(r.Files, r) || ours {
			p.compare(r)
			return
		}
		// A process that was left running may not be the one: then the files are as before.
		for _, f := range r.Files {
			if ok, _ := p.matches(f.Path, want{hash: f.Before}); !ok {
				p.compare(r)
				return
			}
		}
	}
	p.take(r, "changed by something outside the session")
}

// do repeats one call. A command is only started: join waits for it.
func (p *player) do(start, end *ledger.Record) *job {
	in, _ := start.Input.(map[string]any)
	s := Step{Seq: start.Seq, Agent: start.Agent, Tool: start.Tool, What: what(start)}
	p.pace(start)
	switch {
	case start.Tool == "Bash" || start.Tool == "PowerShell":
		cmd, err := p.long(in["command"])
		if err != nil {
			s.How, s.Note = "skipped", "  "+err.Error()
			p.step(s)
			return nil
		}
		s.How, s.Uses = "ran", Uses(cmd)
		for _, u := range s.Uses {
			if !has(p.res.Uses, u) {
				p.res.Uses = append(p.res.Uses, u)
			}
		}
		p.res.Ran++
		return p.run(start, end, p.move(p.sec.text(cmd)), s)
	case hook.FileTools[start.Tool]:
		s.How = "written"
		p.res.Written++
		s.Note = p.write(start, end, in)
		p.step(s)
	case start.Tool == "KillShell" || start.Tool == "KillBash" || start.Tool == "TaskStop":
		for _, k := range []string{"shell_id", "task_id", "bash_id"} {
			if id, ok := in[k].(string); ok {
				for _, j := range p.jobs {
					if j.task == id {
						kill(j.cmd)
					}
				}
			}
		}
	case len(end.Files) > 0:
		p.take(end, "this tool cannot be run again")
	}
	return nil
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
				return fromFile(p, command)
			}
		}
	}
	if p, err := exec.LookPath("bash"); err == nil {
		return exec.Command(p, "-c", command)
	}
	return exec.Command("sh", "-c", command)
}

// fromFile gives bash a command by way of a file. On Windows a program gets its arguments
// as one line of text, at most 32 KB, and Git's bash takes it apart by rules of its own: it
// would change quotes, backslashes and stars in a long script.
func fromFile(bash, command string) *exec.Cmd {
	f, err := os.CreateTemp("", "omnilog-command-*.sh")
	if err != nil {
		return exec.Command(bash, "-c", command)
	}
	f.WriteString(command)
	f.Close()
	return exec.Command(bash, "-c", `c=$(cat "$1"; echo x); rm -f "$1"; shift; eval "${c%x}"`, "bash", filepath.ToSlash(f.Name()))
}

// write does a file tool's work again.
func (p *player) write(start, end *ledger.Record, in map[string]any) string {
	name, _ := in["file_path"].(string)
	if name == "" {
		name, _ = in["notebook_path"].(string)
	}
	if rel, ok := start.Info["file"].(string); ok {
		// The call reached the project by another name (a symbolic link). Without this, the
		// replay would write into the original project.
		name = filepath.Join(p.Into, filepath.FromSlash(rel))
	}
	full := p.at(filepath.ToSlash(name))
	if !filepath.IsAbs(filepath.FromSlash(name)) && !strings.HasPrefix(name, "/") {
		full = filepath.Join(filepath.FromSlash(p.move(start.Cwd)), filepath.FromSlash(p.sec.text(name)))
	}
	if f, _ := start.Info["file"].(string); f != "" { // it was named by way of a link
		full = p.at(f)
	}
	if end.OK != nil && !*end.OK {
		return "  failed then, so not done"
	}
	note, done := "", false
	alone := len(end.Overlap) == 0 && len(start.Overlap) == 0
	for _, f := range end.Files {
		if same, _ := filepath.Abs(p.at(f.Path)); !sameFile(same, full) {
			// Something beside the tool (a formatter, say) changed this one at the same time.
			if alone {
				if err := p.put(f.Path, f.After, f.Mode); f.After == "" {
					os.Remove(p.at(f.Path))
				} else if err != nil {
					note += "  !! " + f.Path + ": " + err.Error()
				}
				p.res.Applied++
				note += "  " + f.Path + " applied from the log"
			}
			continue
		}
		// Next to other calls, the change seen at this call's end may hold theirs too.
		if ok, _ := p.matches(f.Path, want{f.Before, "", f.Unstored, false}); f.After != "" && (ok && alone || start.Tool == "NotebookEdit") {
			if err := p.put(f.Path, f.After, f.Mode); err != nil {
				return "  !! " + err.Error()
			}
			done = true
		} else if alone && start.Tool == "Write" {
			if err := p.put(f.Path, f.After, f.Mode); err != nil {
				return "  !! " + err.Error()
			}
			done = true
		}
	}
	// With no trace of a change, a formatter put the file back, or it was the same.
	seen, was := p.touchedBy(start.Call, full)
	if done || start.Tool != "Write" && !was {
		return note
	}
	// Otherwise from the call's own words: a look that another call took in between may
	// have seen this change first and hold it instead.
	var err error
	switch start.Tool {
	case "Write":
		var text string
		if text, err = p.long(in["content"]); err == nil {
			os.MkdirAll(filepath.Dir(full), 0o755)
			err = os.WriteFile(full, []byte(p.move(p.sec.text(text))), 0o644)
		}
	case "NotebookEdit":
		err = p.put(seen.Path, seen.After, seen.Mode)
	default:
		err = p.edit(full, in)
	}
	if err != nil {
		return note + "  !! " + err.Error()
	}
	return note
}

func (p *player) touchedBy(call, full string) (ledger.File, bool) {
	for path, f := range p.touched[call] {
		if sameFile(p.at(path), full) {
			return f, true
		}
	}
	return ledger.File{}, false
}

func crlf(b []byte) []byte {
	return bytes.ReplaceAll(bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")), []byte("\n"), []byte("\r\n"))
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
		if !bytes.Contains(b, f) && bytes.Contains(b, []byte("\r\n")) { // the tool sees \n only
			f, t = crlf(f), crlf(t)
		}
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
	// Files that the replay touched and the record did not. (While a command runs in the
	// background, it may be ahead of the record.)
	behind := p.anyBehind()
	for path, e := range watch.Walk(p.Into, ".claude/.omnilog") {
		if strings.HasSuffix(path, ".py") {
			p.pySec = max(p.pySec, e.Mtime/1e9)
		}
		if o, ok := p.cache[path]; !behind && (!ok || o.Mtime != e.Mtime || o.Size != e.Size) {
			look(p.recorded(path))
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

// recorded gives a file of this replay the name that the record has for it.
func (p *player) recorded(path string) string {
	if _, ok := p.expect[path]; ok {
		return path
	}
	for name := range p.expect {
		if strings.Contains(name, "[[omnilog:") && p.sec.text(name) == path {
			return name
		}
	}
	return path
}

func (p *player) finish() {
	if p.anyBehind() {
		var fs []ledger.File
		for path := range p.expect {
			fs = append(fs, ledger.File{Path: path})
		}
		p.settle(fs, nil)
	}
	p.stopAll()
	p.sec.loose = 0
	all := map[string]bool{}
	for path := range p.expect {
		if strings.HasPrefix(path, "/") || filepath.IsAbs(filepath.FromSlash(path)) {
			continue // outside the project only file tools are seen: a later command may have changed it
		}
		if strings.Contains(path, "[[omnilog:") {
			p.at(path) // learns the name's value
		}
		all[path] = true
	}
	for path := range watch.Walk(p.Into, ".claude/.omnilog") {
		all[p.recorded(path)] = true
	}
	for path := range all {
		w, loose := p.expect[path], p.sec.loose
		ok, why := p.matches(path, w)
		if w.hash != "" {
			p.res.Files++
		}
		if b := p.began[path]; b.hash != w.hash || (w.hash != "" && b.mode != w.mode) {
			p.res.Changed++
		}
		if ok && p.sec.loose == loose {
			continue
		}
		d := Diff{Path: path, Why: why}
		if e, there := watch.One(p.at(path), path, func(_ string, raw []byte) (string, error) { return store.Sum(raw), nil }); there {
			d.Got = e.Mode + " " + e.Hash
		}
		if !ok {
			p.res.Differ = append(p.res.Differ, d)
		} else {
			d.Why = "holds a removed secret whose value could not be checked"
			if w.unread {
				d.Why = "could not be read when it was recorded"
			}
			p.res.Unsure = append(p.res.Unsure, d)
		}
	}
	for _, l := range [][]Diff{p.res.Differ, p.res.Unsure} {
		sort.Slice(l, func(i, j int) bool { return l[i].Path < l[j].Path })
	}
	p.res.Loose = p.sec.loose
	p.res.Match = len(p.res.Differ) == 0
}
