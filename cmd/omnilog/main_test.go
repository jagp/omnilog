package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jagp/omnilog/internal/ledger"
	"github.com/jagp/omnilog/internal/redact"
	"github.com/jagp/omnilog/internal/replay"
)

var prog string

func TestMain(m *testing.M) {
	d, _ := os.MkdirTemp("", "omnilog-test")
	prog = filepath.Join(d, "omnilog-under-test.exe")
	if out, err := exec.Command("go", "build", "-o", prog, ".").CombinedOutput(); err != nil {
		fmt.Println(string(out))
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(d)
	os.Exit(code)
}

type project struct {
	t       *testing.T
	dir     string
	env     []string
	session string
	n       int
}

func newProject(t *testing.T) *project {
	base, _ := filepath.EvalSymlinks(t.TempDir())
	p := &project{t: t, dir: filepath.Join(base, "my project"), session: "s-1"}
	os.MkdirAll(p.dir, 0o755)
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "OMNILOG_") && !strings.HasPrefix(kv, "CLAUDE") {
			p.env = append(p.env, kv)
		}
	}
	p.env = append(p.env, "CLAUDE_CONFIG_DIR="+filepath.Join(base, "config"), "CLAUDE_PROJECT_DIR="+p.dir)
	return p
}

func (p *project) cmd(in []byte, args ...string) (string, int) {
	c := exec.Command(prog, args...)
	c.Dir, c.Env, c.Stdin = p.dir, p.env, bytes.NewReader(in)
	out, _ := c.CombinedOutput()
	return string(out), c.ProcessState.ExitCode()
}

func (p *project) hook(event string, more map[string]any) {
	p.t.Helper()
	e := map[string]any{"session_id": p.session, "cwd": p.dir, "hook_event_name": event}
	for k, v := range more {
		e[k] = v
	}
	b, _ := json.Marshal(e)
	if out, code := p.cmd(b, "hook"); code != 0 || out != "" {
		p.t.Fatalf("hook %s: exit %d, said %q", event, code, out)
	}
}

func (p *project) write(name, text string) {
	f := filepath.Join(p.dir, filepath.FromSlash(name))
	os.MkdirAll(filepath.Dir(f), 0o755)
	if err := os.WriteFile(f, []byte(text), 0o644); err != nil {
		p.t.Fatal(err)
	}
}

func (p *project) id() string { p.n++; return fmt.Sprintf("toolu_%d", p.n) }

// bash really runs the command between its two hooks.
func (p *project) bash(command string, more map[string]any) {
	p.t.Helper()
	call := map[string]any{"tool_name": "Bash", "tool_use_id": p.id(), "tool_input": map[string]any{"command": command, "description": "Run it"}}
	for k, v := range more {
		call[k] = v
	}
	p.hook("PreToolUse", call)
	c := exec.Command(shellPath(), "-c", command)
	c.Dir, c.Env = p.dir, p.env
	out, err := c.CombinedOutput()
	if err != nil {
		call["error"] = "Exit code 1\n" + string(out)
		p.hook("PostToolUseFailure", call)
		return
	}
	call["tool_response"] = map[string]any{"stdout": strings.TrimRight(string(out), "\n"), "stderr": "", "interrupted": false}
	p.hook("PostToolUse", call)
}

func shellPath() string {
	if runtime.GOOS == "windows" {
		return `C:\Program Files\Git\bin\bash.exe`
	}
	return "bash"
}

func (p *project) edit(name, from, to string) {
	p.t.Helper()
	f := filepath.Join(p.dir, filepath.FromSlash(name))
	call := map[string]any{"tool_name": "Edit", "tool_use_id": p.id(), "tool_input": map[string]any{"file_path": f, "old_string": from, "new_string": to}}
	p.hook("PreToolUse", call)
	b, _ := os.ReadFile(f)
	p.write(name, strings.Replace(string(b), from, to, 1))
	call["tool_response"] = map[string]any{"filePath": f, "originalFile": string(b), "userModified": false}
	p.hook("PostToolUse", call)
}

func (p *project) logFile() string { return filepath.Join(p.dir, ".claude", ".omnilog", "log.jsonl") }

func (p *project) records() []*ledger.Record {
	b, _ := os.ReadFile(p.logFile())
	return ledger.Verify(b, ledger.Checks{}).Parsed
}

func (p *project) intact() {
	p.t.Helper()
	if out, code := p.cmd(nil, "verify"); code != 0 {
		p.t.Fatalf("verify: exit %d\n%s", code, out)
	}
	if b, err := os.ReadFile(filepath.Join(filepath.Dir(p.dir), "config", "omnilog", "errors.log")); err == nil {
		p.t.Fatalf("omnilog had errors:\n%s", b)
	}
}

func TestRecordsWhatHappened(t *testing.T) {
	p := newProject(t)
	p.write("a.txt", "one\n")
	p.hook("SessionStart", map[string]any{"source": "startup"})
	p.bash("echo two >> a.txt; echo new > 'b c.txt'", map[string]any{"agent_id": "agent77", "agent_type": "Explore"})
	p.edit("a.txt", "one", "ONE")
	p.write("a.txt", "a person was here\n")
	p.bash("rm a.txt", nil)
	p.bash("echo oops >&2; exit 3", nil)
	p.hook("SessionEnd", map[string]any{"reason": "other"})
	p.intact()

	var got []string
	for _, r := range p.records() {
		s := r.Event
		if r.OK != nil && !*r.OK {
			s += " failed"
		}
		for _, f := range r.Files {
			m := "~"
			if f.Before == "" {
				m = "+"
			} else if f.After == "" {
				m = "-"
			}
			s += " " + m + f.Path
		}
		got = append(got, s)
	}
	want := []string{"log.open", "session.start", "call.start", "call.end ~a.txt +b c.txt", "call.start", "call.end ~a.txt",
		"change ~a.txt", "call.start", "call.end -a.txt", "call.start", "call.end failed", "session.end"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	rs := p.records()
	if in := rs[2].Input.(map[string]any); in["command"] != "echo two >> a.txt; echo new > 'b c.txt'" || rs[2].Agent != "agent77" || rs[2].AgentType != "Explore" {
		t.Errorf("the true command or its agent is missing: %+v", rs[2])
	}
	if b, _ := os.ReadFile(filepath.Join(filepath.Dir(p.logFile()), ".gitignore")); string(b) != "*\n" {
		t.Error("the log's folder does not hide itself from git")
	}
}

func TestParallelHooks(t *testing.T) {
	p := newProject(t)
	p.write("a.txt", "x")
	p.hook("SessionStart", map[string]any{"source": "startup"})
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := map[string]any{"tool_name": "Bash", "tool_use_id": fmt.Sprint("par", i), "agent_id": fmt.Sprint("agent", i), "tool_input": map[string]any{"command": fmt.Sprint("echo ", i)}}
			p.hook("PreToolUse", c)
			c["tool_response"] = map[string]any{"stdout": fmt.Sprint(i)}
			p.hook("PostToolUse", c)
		}()
	}
	wg.Wait()
	p.intact()
	if n := len(p.records()); n != 2+48 {
		t.Errorf("%d records, want 50", n)
	}
}

// Whatever arrives on stdin, the hook exits 0 and is silent.
func TestHookNeverBreaksASession(t *testing.T) {
	p := newProject(t)
	for _, in := range []string{"", "{", "null", "[]", `"x"`, `{"hook_event_name":"PreToolUse"}`, `{"hook_event_name":"PostToolUse","tool_input":[1],"tool_name":7}`,
		`{"hook_event_name":"Stop","transcript_path":"/nowhere"}`, `{"hook_event_name":"Unheard"}`, "\xff\xfe", strings.Repeat("[", 100000)} {
		if out, code := p.cmd([]byte(in), "hook"); code != 0 || out != "" {
			t.Errorf("%.40q: exit %d, %q", in, code, out)
		}
	}
	os.WriteFile(filepath.Join(filepath.Dir(p.dir), "file"), nil, 0o644)
	p.env = append(p.env, "OMNILOG_FILE="+filepath.Join(filepath.Dir(p.dir), "file", "log.jsonl"))
	p.hook("SessionStart", nil)
}

func TestScope(t *testing.T) {
	cfg := func(p *project, s string) { p.write(".claude/omnilog.local.md", s) }
	exists := func(f string) bool { _, err := os.Stat(f); return err == nil }

	p := newProject(t)
	cfg(p, "---\nscope: off\n---\n")
	p.bash("true", nil)
	if exists(filepath.Dir(p.logFile())) {
		t.Error("scope: off left a trace in a project that was never logged")
	}
	p = newProject(t)
	cfg(p, "---\n---\nscope: off\n")
	p.bash("true", nil)
	if !exists(p.logFile()) {
		t.Error("text below the frontmatter switched logging off")
	}
	p = newProject(t)
	cfg(p, "---\nscope: global\n---\n")
	p.bash("true", nil)
	if exists(p.logFile()) || !exists(filepath.Join(filepath.Dir(p.dir), "config", "omnilog", "global.jsonl")) {
		t.Error("scope: global went to the wrong place")
	}
	p = newProject(t)
	other := filepath.Join(filepath.Dir(p.dir), "elsewhere", "x.md")
	p.env = append(p.env, "OMNILOG_FILE= "+other+" ")
	cfg(p, "---\nenabled: false\n---\n")
	p.bash("true", nil)
	if exists(p.logFile()) || !exists(strings.TrimSuffix(other, ".md")+".jsonl") {
		t.Error("OMNILOG_FILE did not win over enabled: false")
	}
	p = newProject(t)
	p.env = append(p.env, "CLAUDE_PROJECT_DIR="+filepath.Join(p.dir, "gone"))
	p.hook("SessionStart", nil)
	if exists(filepath.Join(p.dir, "gone")) {
		t.Error("a project folder that does not exist was made")
	}
}

// Switching the log off, acting, and switching it on again leaves two marks.
func TestSwitchingOffShows(t *testing.T) {
	p := newProject(t)
	p.bash("echo 1 > f", nil)
	p.write(".claude/omnilog.local.md", "---\nenabled: false\n---\n")
	p.bash("echo secret deed > f", nil)
	p.bash("echo another", nil)
	p.write(".claude/omnilog.local.md", "")
	p.bash("echo 2 > g", nil)
	p.intact()
	var ev []string
	for _, r := range p.records() {
		if strings.HasPrefix(r.Event, "log.o") || r.Event == "change" {
			ev = append(ev, r.Event)
		}
	}
	if fmt.Sprint(ev) != "[log.open log.off log.on change]" {
		t.Errorf("%v", ev)
	}
}

func (p *project) replay(into string, more ...string) (*replay.Result, string) {
	p.t.Helper()
	out, _ := p.cmd(nil, append(append([]string{"replay", "--here", "--quiet", "--json", "--into", into}, more...), p.logFile())...)
	r := &replay.Result{}
	if err := json.Unmarshal([]byte(out), r); err != nil {
		p.t.Fatalf("replay said: %s", out)
	}
	return r, out
}

func TestReplay(t *testing.T) {
	p := newProject(t)
	p.write("src/a.py", "x = 1\n")
	p.write("data.bin", "\x00\x01\xff\xfe binary \x80")
	p.hook("SessionStart", map[string]any{"source": "startup"})
	p.bash("mkdir -p out && cat src/a.py src/a.py > out/twice.py && printf 'a\\r\\nb' > crlf.txt", nil)
	p.edit("src/a.py", "x = 1", "x = 2")
	p.write("notes.md", "written by a person")
	p.bash("cp src/a.py '"+p.dir+"/abs.py'; rm data.bin", nil)
	p.bash("echo half > half.txt; exit 1", nil)
	p.hook("SessionEnd", nil)
	r, out := p.replay(filepath.Join(filepath.Dir(p.dir), "again"))
	if !r.Match || r.Ran != 3 || r.Written != 1 || r.Applied != 1 {
		t.Fatalf("%s", out)
	}
	if b, _ := os.ReadFile(filepath.Join(filepath.Dir(p.dir), "again", "abs.py")); string(b) != "x = 2\n" {
		t.Errorf("abs.py holds %q", b)
	}
}

// The check itself must be able to fail.
func TestReplayNoticesADifference(t *testing.T) {
	p := newProject(t)
	p.hook("SessionStart", map[string]any{"source": "startup"})
	marker := filepath.Join(filepath.Dir(p.dir), "marker")
	p.bash("if [ -e '"+filepath.ToSlash(marker)+"' ]; then echo B > f; else echo A > f; fi", nil)
	os.WriteFile(marker, nil, 0o644)
	if r, out := p.replay(filepath.Join(filepath.Dir(p.dir), "again")); r.Match || len(r.Differ) != 1 || r.Differ[0].Path != "f" {
		t.Fatalf("%s", out)
	}
}

// A session whose secret was removed from the log still replays.
func TestReplayWithoutTheSecret(t *testing.T) {
	p := newProject(t)
	secret := "ghp_" + "R8s2kVq0ZtY7nLw3" + "XbC5mHd9JfGa1PeQ6uTo"
	p.write(".env", "GITHUB_TOKEN="+secret+"\nMODE=dev\n")
	p.hook("SessionStart", map[string]any{"source": "startup"})
	p.bash("grep TOKEN .env | cut -d= -f2 > copy.txt; wc -l < .env > lines", nil)
	p.bash("printf 'token: %s\\n' "+secret+" > conf.yml", nil)
	p.bash("cmp <(cat copy.txt) <(cut -d' ' -f2 conf.yml) && echo same > verdict", nil)
	p.hook("SessionEnd", nil)
	filepath.WalkDir(filepath.Dir(p.logFile()), func(f string, d os.DirEntry, _ error) error {
		if b, _ := os.ReadFile(f); bytes.Contains(b, []byte(secret)) {
			t.Errorf("the secret is in %s", f)
		}
		return nil
	})
	if r, out := p.replay(filepath.Join(filepath.Dir(p.dir), "again")); !r.Match {
		t.Fatalf("%s", out)
	}
}

// Not only the log: nothing omnilog keeps, here or in the user's folder, may hold a secret.
func TestNoSecretInAnyWorkingFile(t *testing.T) {
	p := newProject(t)
	secret := "ghp_" + "Zk3Vt8Qw1Lm6Xc9B" + "nR4sJ7hG2fD5yT0aPe"
	p.write("backup-"+secret+".txt", "x")
	p.hook("SessionStart", map[string]any{"source": "startup"})
	out := filepath.Join(filepath.Dir(p.dir), "outside-"+secret)
	call := map[string]any{"tool_name": "Write", "tool_use_id": "w1", "tool_input": map[string]any{"file_path": out, "content": "key " + secret}}
	p.hook("PreToolUse", call)
	look := func() {
		t.Helper()
		for _, root := range []string{filepath.Dir(p.logFile()), filepath.Join(filepath.Dir(p.dir), "config")} {
			filepath.WalkDir(root, func(f string, d os.DirEntry, _ error) error {
				if b, _ := os.ReadFile(f); bytes.Contains(b, []byte(secret)) || strings.Contains(f, secret) {
					t.Errorf("the secret is in %s", f)
				}
				return nil
			})
		}
	}
	look() // while the call is open
	os.WriteFile(out, []byte("key "+secret), 0o644)
	call["tool_response"] = map[string]any{"type": "create"}
	p.hook("PostToolUse", call)
	p.env = append(p.env, "OMNILOG_ANCHOR=git:https://me:"+secret+"@example.invalid/x")
	p.hook("Stop", nil)
	p.hook("PreToolUse", map[string]any{"tool_name": "Bash", "tool_use_id": "b", "tool_input": map[string]any{"command": "git push https://me:" + secret + "@h/x"}})
	time.Sleep(300 * time.Millisecond)
	look()
	if out, _ := p.cmd(nil, "verify"); strings.Contains(out, secret) {
		t.Errorf("verify printed the secret: %s", out)
	}
	rs := p.records()
	n := 0
	for _, r := range rs {
		for _, f := range r.Files {
			if strings.Contains(f.Path, "outside-") && f.After != "" {
				n++
			}
		}
	}
	if n != 1 {
		t.Errorf("the outside file was recorded %d times", n)
	}
}

func TestTamperedContentsAreFound(t *testing.T) {
	p := newProject(t)
	p.bash("echo hello > f", nil)
	p.intact()
	var h string
	for _, r := range p.records() {
		for _, f := range r.Files {
			h = f.After
		}
	}
	obj := filepath.Join(filepath.Dir(p.logFile()), "objects", h[:2], h[2:])
	os.Chmod(obj, 0o600)
	os.WriteFile(obj, []byte("other\n"), 0o600)
	if out, code := p.cmd(nil, "verify"); code != 1 || !strings.Contains(out, "ALTERED") {
		t.Errorf("exit %d\n%s", code, out)
	}
	os.Remove(obj)
	if _, code := p.cmd(nil, "verify"); code != 1 {
		t.Error("missing contents passed")
	}
}

func TestStopCostAndUnrecordedCalls(t *testing.T) {
	p := newProject(t)
	tr := filepath.Join(filepath.Dir(p.dir), "t.jsonl")
	line := func(v any) string { b, _ := json.Marshal(v); return string(b) + "\n" }
	use := func(req string, out int, id string) string {
		return line(map[string]any{"type": "assistant", "requestId": req, "message": map[string]any{"model": "m", "usage": map[string]any{"output_tokens": out}, "content": []any{map[string]any{"type": "tool_use", "id": id}}}})
	}
	res := line(map[string]any{"type": "user", "message": map[string]any{"content": []any{map[string]any{"type": "tool_result"}}}})
	text := line(map[string]any{"type": "user", "message": map[string]any{"content": "earlier"}}) + use("r0", 999, "old") + res +
		line(map[string]any{"type": "user", "message": map[string]any{"content": "the prompt"}}) +
		use("r1", 100, "toolu_1") + use("r1", 100, "toolu_1") + res +
		line(map[string]any{"type": "user", "isMeta": true, "message": map[string]any{"content": "injected"}}) +
		use("r2", 23, "never_hooked") + res +
		line(map[string]any{"type": "assistant", "requestId": "r3", "message": map[string]any{"model": "<synthetic>", "usage": map[string]any{"output_tokens": 5}, "content": []any{}}})
	os.WriteFile(tr, []byte(text), 0o644)
	p.bash("true", nil)
	p.hook("Stop", map[string]any{"transcript_path": tr})
	rs := p.records()
	i := rs[len(rs)-1].Info
	if fmt.Sprintf("%v %v %v", i["output_tokens"], i["calls"], i["unrecorded"]) != "123 2 [never_hooked]" {
		t.Errorf("%v", i)
	}
}

func TestAnchors(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	p := newProject(t)
	base := filepath.Dir(p.dir)
	bare := filepath.Join(base, "remote.git")
	git := func(dir string, a ...string) string {
		c := exec.Command("git", a...)
		c.Dir = dir
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %s", a, out)
		}
		return strings.TrimSpace(string(out))
	}
	git(base, "init", "-q", "--bare", bare)
	git(p.dir, "init", "-q")
	git(p.dir, "remote", "add", "origin", bare)
	p.write(".claude/omnilog.local.md", "---\nanchor: git\n---\n")
	p.bash("echo 1 > f", nil)
	for i := 0; i < 2; i++ {
		if out, code := p.cmd(nil, "anchor"); code != 0 {
			t.Fatal(out)
		}
		p.bash("echo more", nil)
	}
	if out, code := p.cmd(nil, "verify"); code != 0 || !strings.Contains(out, "Confirmed by an outside fingerprint") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if n := git(bare, "rev-list", "--count", "omnilog-anchors"); n != "2" {
		t.Errorf("%s commits on the anchor branch", n)
	}
	if git(p.dir, "status", "--porcelain") != "?? .claude/\n?? f" {
		t.Errorf("anchoring touched the project: %q", git(p.dir, "status", "--porcelain"))
	}
	f, _ := os.ReadFile(p.logFile()) // a write that was cut off, seen before the next hook
	next := len(p.records())
	appendTo(p.logFile(), fmt.Sprintf(`{"v":2,"seq":%d,"ts":"2026-01-01T00:0`, next))
	p.intact()
	os.WriteFile(p.logFile(), f, 0o600)
	appendTo(p.logFile(), fmt.Sprintf(`{"v":2,"seq":%d,"ts":"2026-01-01T00:0`, next+1))
	if _, code := p.cmd(nil, "verify"); code != 1 {
		t.Error("a fragment with a wrong number passed")
	}
	os.WriteFile(p.logFile(), f, 0o600)
	// Everything local is wiped and written anew with the same key: only the remote knows.
	os.RemoveAll(filepath.Dir(p.logFile()))
	os.RemoveAll(filepath.Join(base, "config", "omnilog", "heads"))
	p.bash("echo innocent", nil)
	if out, code := p.cmd(nil, "verify"); code != 1 || !strings.Contains(out, "put in its place") {
		t.Errorf("a replaced log passed: exit %d\n%s", code, out)
	}
}

// A hostile repository must not be able to run a command through its settings.
func TestProjectCannotChooseACommand(t *testing.T) {
	p := newProject(t)
	p.write(".claude/omnilog.local.md", "---\nanchor: cmd:touch pwned\n---\n")
	p.bash("true", nil)
	if out, _ := p.cmd(nil, "anchor"); !strings.Contains(out, "No outside place") {
		t.Errorf("%s", out)
	}
}

func TestIDsMatchPlaceholders(t *testing.T) {
	if got := redact.Placeholder("k", redact.ID([]byte("key"), "v")); len(got) != len("[[omnilog:k:123456789012]]") {
		t.Error(got)
	}
}

// Attacks found by an adversarial review of 2.0's first version. Each once passed unseen.
func TestAttacks(t *testing.T) {
	cut := func(p *project, n int) {
		b, _ := os.ReadFile(p.logFile())
		ls := bytes.SplitAfter(b, []byte("\n"))
		os.WriteFile(p.logFile(), bytes.Join(ls[:len(ls)-1-n], nil), 0o600)
	}
	home := func(p *project, s string) string { return filepath.Join(filepath.Dir(p.dir), "config", "omnilog", s) }
	for name, a := range map[string]struct {
		do   func(p *project)
		want string
	}{
		"end cut, note removed":     {func(p *project) { cut(p, 3); os.RemoveAll(home(p, "heads")) }, "no note of where"},
		"starting contents changed": {func(p *project) { damageObject(p, "base\n") }, "changed after it was stored"},
		"junk line":                 {func(p *project) { appendTo(p.logFile(), "nothing happened\n") }, "not records"},
		"file list forged": {func(p *project) {
			fs, _ := filepath.Glob(filepath.Join(filepath.Dir(p.logFile()), "index-*"))
			b, _ := os.ReadFile(fs[0])
			b[len(b)/2] ^= 1
			os.WriteFile(fs[0], b, 0o600)
		}, "list of the project's files"},
		"file list removed": {func(p *project) {
			fs, _ := filepath.Glob(filepath.Join(filepath.Dir(p.logFile()), "index-*"))
			os.Remove(fs[0])
		}, "list of the project's files"},
	} {
		t.Run(name, func(t *testing.T) {
			p := newProject(t)
			p.write("base.txt", "base\n")
			p.hook("SessionStart", map[string]any{"source": "startup"})
			p.bash("echo 1 > a", nil)
			a.do(p)
			p.bash("echo 2 > a", nil)
			if out, code := p.cmd(nil, "verify"); code != 1 || !strings.Contains(out, a.want) {
				t.Errorf("exit %d\n%s", code, out)
			}
		})
	}
}

func appendTo(f, s string) {
	h, _ := os.OpenFile(f, os.O_APPEND|os.O_WRONLY, 0)
	h.WriteString(s)
	h.Close()
}

// damageObject changes stored contents wherever the store keeps them.
func damageObject(p *project, contents string) {
	n := 0
	filepath.WalkDir(filepath.Join(filepath.Dir(p.logFile()), "objects"), func(f string, d os.DirEntry, _ error) error {
		if d.IsDir() {
			return nil
		}
		b, _ := os.ReadFile(f)
		if c := bytes.ReplaceAll(b, []byte(contents), bytes.Repeat([]byte("X"), len(contents))); !bytes.Equal(b, c) {
			os.Chmod(f, 0o600)
			os.WriteFile(f, c, 0o600)
			n++
		}
		return nil
	})
	if n == 0 {
		p.t.Fatal("the contents were not found in the store")
	}
}

// With the key, the notes and the log all gone, only the outside place knows.
func TestAnchorOutlivesTheKey(t *testing.T) {
	p := newProject(t)
	base := filepath.Dir(p.dir)
	p.env = append(p.env, "OMNILOG_ANCHOR=dir:"+filepath.Join(base, "outside"))
	p.bash("echo evil > a", nil)
	if out, code := p.cmd(nil, "verify"); code != 2 || !strings.Contains(out, "NOT CONFIRMED") {
		t.Errorf("before the first fingerprint: exit %d\n%s", code, out)
	}
	p.cmd(nil, "anchor")
	if out, code := p.cmd(nil, "verify"); code != 0 {
		t.Errorf("exit %d\n%s", code, out)
	}
	os.RemoveAll(filepath.Join(base, "config"))
	os.RemoveAll(filepath.Dir(p.logFile()))
	p.bash("echo innocent", nil)
	if out, code := p.cmd(nil, "verify"); code != 1 || !strings.Contains(out, "stood here") {
		t.Errorf("exit %d\n%s", code, out)
	}
}

func TestMovedCopiedAndOtherKeys(t *testing.T) {
	p := newProject(t)
	p.bash("echo 1 > a", nil)
	was := p.dir
	p.dir = was + " moved"
	if err := os.Rename(was, p.dir); err != nil {
		t.Fatal(err)
	}
	p.env = append(p.env, "CLAUDE_PROJECT_DIR="+p.dir)
	p.intact()
	p.bash("echo 2 > a", nil)
	p.intact()

	copied := was + " copy"
	if err := os.CopyFS(copied, os.DirFS(p.dir)); err != nil {
		t.Fatal(err)
	}
	p.bash("echo 3 > a", nil) // the original goes on first
	q := *p
	q.dir, q.env = copied, append(append([]string{}, p.env...), "CLAUDE_PROJECT_DIR="+copied)
	q.bash("echo 4 > a", nil)
	q.intact()
	p.intact()

	// A machine that lost its key (a rebuilt container) starts a log of its own; the old one
	// stays whole beside it and is still checked.
	os.RemoveAll(filepath.Join(filepath.Dir(p.dir), "config"))
	p.bash("echo 5 > a", nil)
	p.intact()
	old, _ := filepath.Glob(filepath.Join(filepath.Dir(p.logFile()), "log-*.jsonl"))
	if len(old) != 1 {
		t.Fatalf("%v", old)
	}
	b, _ := os.ReadFile(old[0])
	os.WriteFile(old[0], b[:bytes.LastIndexByte(b[:len(b)-1], '\n')+1], 0o600)
	if out, code := p.cmd(nil, "verify"); code != 1 {
		t.Errorf("the older log was cut unseen: %s", out)
	}
}

// Moving folders about is not tampering, whatever ends up where.
func TestSwappedAndReusedFolders(t *testing.T) {
	for _, anchored := range []bool{false, true} {
		p := newProject(t)
		base := filepath.Dir(p.dir)
		if anchored {
			p.env = append(p.env, "OMNILOG_ANCHOR=dir:"+filepath.Join(base, "outside"))
		}
		at := func(dir string) *project {
			q := *p
			q.dir, q.env = dir, append(append([]string{}, p.env...), "CLAUDE_PROJECT_DIR="+dir)
			return &q
		}
		a, b := p.dir, p.dir+" b"
		mv := func(from, to string) {
			if err := os.Rename(from, to); err != nil {
				t.Fatal(err)
			}
		}
		use := func(dir string) {
			q := at(dir)
			q.bash("echo "+q.id()+" > f", nil)
			if anchored {
				q.cmd(nil, "anchor")
			}
		}
		use(a)
		mv(a, b)
		use(b)
		os.Mkdir(a, 0o755) // a new project where the old one was
		use(a)
		at(a).intact()
		at(b).intact()
		mv(a, a+"x")
		mv(b, a)
		mv(a+"x", b)
		use(a)
		use(b)
		at(a).intact()
		at(b).intact()
	}
}

// What cannot be written now is written later, and says why.
func TestLateEvents(t *testing.T) {
	p := newProject(t)
	p.bash("echo 1 > a", nil)
	os.Rename(p.logFile(), p.logFile()+".hidden")
	os.Mkdir(p.logFile(), 0o700)
	p.hook("PreToolUse", map[string]any{"tool_name": "Bash", "tool_use_id": "hidden-1", "tool_input": map[string]any{"command": "echo the hidden deed"}})
	os.Remove(p.logFile())
	os.Rename(p.logFile()+".hidden", p.logFile())
	p.bash("echo 2 > a", nil)
	out, _ := p.cmd(nil, "show")
	if !strings.Contains(out, "the hidden deed") || !strings.Contains(out, "recorded late") {
		t.Errorf("%s", out)
	}
	if out, code := p.cmd(nil, "verify"); code != 0 || !strings.Contains(out, "recorded late") {
		t.Errorf("exit %d\n%s", code, out)
	}
}

// A repository brings its own .claude folder. Nothing in it may reach outside the project.
func TestHostileRepository(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links need rights that a test account may not have")
	}
	victim := func(p *project) string {
		f := filepath.Join(filepath.Dir(p.dir), "victim")
		os.WriteFile(f, []byte("PRECIOUS\n"), 0o644)
		return f
	}
	safe := func(p *project, f string) {
		p.t.Helper()
		if b, _ := os.ReadFile(f); string(b) != "PRECIOUS\n" {
			p.t.Errorf("the victim now holds %.60q", b)
		}
		if _, err := os.Stat(filepath.Join(filepath.Dir(f), "PWNED")); err == nil {
			p.t.Error("a command from the repository ran")
		}
	}
	for _, cfg := range []string{"scope: global\npath: VICTIM", "anchor: git:--upload-pack=touch PWNED;false", "anchor: git:ext::sh -c touch% PWNED", "anchor: dir:VICTIM"} {
		p := newProject(t)
		v := victim(p)
		exec.Command("git", "init", "-q", p.dir).Run()
		p.write(".claude/omnilog.local.md", "---\n"+strings.NewReplacer("VICTIM", v, "PWNED", filepath.Join(filepath.Dir(v), "PWNED")).Replace(cfg)+"\n---\n")
		p.bash("echo hi", nil)
		p.hook("Stop", nil)
		p.cmd(nil, "anchor")
		p.cmd(nil, "verify")
		safe(p, v)
	}
	for _, name := range []string{"log.jsonl", "open.json", "lock", "off", ".gitignore", ""} {
		p := newProject(t)
		v := victim(p)
		d := filepath.Dir(p.logFile())
		if name == "" {
			os.MkdirAll(filepath.Dir(d), 0o755)
			os.Mkdir(filepath.Join(filepath.Dir(v), "folder"), 0o755)
			os.Symlink(filepath.Join(filepath.Dir(v), "folder"), d)
		} else {
			os.MkdirAll(d, 0o755)
			os.Symlink(v, filepath.Join(d, name))
		}
		p.bash("echo hi", nil)
		safe(p, v)
	}
	p := newProject(t)
	p.write(".claude/x", "")
	os.Symlink("/dev/zero", filepath.Join(p.dir, ".claude", "omnilog.local.md"))
	os.Symlink("/dev/zero", filepath.Join(p.dir, ".env"))
	exec.Command("mkfifo", filepath.Join(p.dir, ".env.pipe"), filepath.Join(p.dir, "pipe")).Run()
	p.bash("echo hi", nil)
	p.intact()
}

func TestNothingRawReachesTheScreen(t *testing.T) {
	p := newProject(t)
	p.bash("true \x1b]0;gone\a\x1b[2K \u202e", nil)
	if out, _ := p.cmd(nil, "show"); strings.ContainsAny(out, "\x1b\a\u202e") {
		t.Errorf("%q", out)
	}
}

func TestVersionsAgree(t *testing.T) {
	b, _ := os.ReadFile(filepath.Join("..", "..", ".claude-plugin", "plugin.json"))
	if !strings.Contains(string(b), `"version": "`+version+`"`) {
		t.Errorf("plugin.json does not say %s", version)
	}
}

// A hook that fails after it has looked at the files must leave the change for the next one.
func TestNoChangeIsLostToAFailure(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 && runtime.GOOS != "linux" {
		t.Skip("needs folder rights")
	}
	p := newProject(t)
	p.bash("echo 1 > a", nil)
	call := map[string]any{"tool_name": "Bash", "tool_use_id": "x9", "tool_input": map[string]any{"command": "echo 2 > a"}}
	p.hook("PreToolUse", call)
	p.write("a", "a new content that is not in the store\n")
	objects := filepath.Join(filepath.Dir(p.logFile()), "objects")
	os.Rename(objects, objects+".hidden")
	os.WriteFile(objects, nil, 0o600) // nothing can be stored now
	call["tool_response"] = map[string]any{"stdout": ""}
	p.hook("PostToolUse", call)
	os.Remove(objects)
	os.Rename(objects+".hidden", objects)
	p.bash("true", nil)
	out, _ := p.cmd(nil, "show")
	if !strings.Contains(out, "~a]") {
		t.Errorf("%s", out)
	}
	p.cmd(nil, "verify")
}

// Found by the sealed check: a forger without this machine's key re-signs the whole log with
// another, and the next hook puts the forgery aside as if it were just an older log.
func TestForgeryIsNotPutAsideQuietly(t *testing.T) {
	p := newProject(t)
	p.hook("SessionStart", map[string]any{"source": "startup"})
	p.bash("exit 1", nil)
	p.bash("echo 1 > a", nil)
	_, k, _ := ed25519.GenerateKey(nil)
	pub := base64.RawURLEncoding.EncodeToString(k.Public().(ed25519.PublicKey))
	prev, out := ledger.Zero, []byte(nil)
	yes := true
	for _, r := range p.records() {
		if r.Event == "log.open" {
			r.Info["pub"] = pub
		}
		if r.OK != nil {
			r.OK, r.Result = &yes, nil
		}
		r.Prev = prev
		line, _ := ledger.Encode(r, k)
		prev = r.Hash
		out = append(append(out, line...), '\n')
	}
	os.WriteFile(p.logFile(), out, 0o600)
	for _, when := range []string{"at once", "after more work"} {
		if out, code := p.cmd(nil, "verify"); code != 1 {
			t.Errorf("%s: exit %d\n%s", when, code, out)
		}
		p.bash("echo 2 > a", nil)
	}
}

// The outside place knows of a log that is not there any more.
func TestLogGoneButFingerprinted(t *testing.T) {
	p := newProject(t)
	base := filepath.Dir(p.dir)
	outside := filepath.Join(base, "outside")
	p.env = append(p.env, "OMNILOG_ANCHOR=dir:"+outside)
	p.bash("echo 1 > a", nil)
	p.cmd(nil, "anchor")
	os.RemoveAll(filepath.Dir(p.logFile()))
	os.RemoveAll(filepath.Join(base, "config"))
	if out, code := p.cmd(nil, "verify"); code != 1 || !strings.Contains(out, "which this log does not") {
		t.Errorf("exit %d\n%s", code, out)
	}
	fs, _ := filepath.Glob(filepath.Join(outside, "*.jsonl"))
	if out, code := p.cmd(nil, "verify", "--anchors", fs[0]); code != 1 {
		t.Errorf("--anchors: exit %d\n%s", code, out)
	}
}
