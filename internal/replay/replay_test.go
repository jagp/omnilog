package replay

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jagp/omnilog/internal/hook"
	"github.com/jagp/omnilog/internal/ledger"
	"github.com/jagp/omnilog/internal/machine"
	"github.com/jagp/omnilog/internal/redact"
	"github.com/jagp/omnilog/internal/store"
)

// These tests record small sessions with the real hook code, with commands that really
// run, and replay them in another folder. Each one is a fault that a real session had.

type session struct {
	t    *testing.T
	base string
	dir  string
	id   string
	n    int
}

func record(t *testing.T) *session {
	if runtime.GOOS == "windows" {
		t.Skip("the commands here are for a Unix shell")
	}
	base, _ := filepath.EvalSymlinks(t.TempDir())
	s := &session{t: t, base: base, dir: filepath.Join(base, "proj"), id: "s-1"}
	os.MkdirAll(s.dir, 0o755)
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "OMNILOG_") || strings.HasPrefix(k, "GIT_") {
			t.Setenv(k, "")
			os.Unsetenv(k)
		}
	}
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(base, "config"))
	t.Setenv("CLAUDE_PROJECT_DIR", s.dir)
	t.Setenv("HOME", base) // no settings of this machine's git
	return s
}

func (s *session) hook(event string, more map[string]any) {
	s.t.Helper()
	e := map[string]any{"session_id": s.id, "cwd": s.dir, "hook_event_name": event}
	for k, v := range more {
		e[k] = v
	}
	b, _ := json.Marshal(e)
	if err := hook.Handle(b, "test"); err != nil {
		s.t.Fatalf("%s: %v", event, err)
	}
}

func (s *session) start() { s.hook("SessionStart", map[string]any{"source": "startup"}) }

func (s *session) call(tool string, in map[string]any) map[string]any {
	s.n++
	c := map[string]any{"tool_name": tool, "tool_use_id": fmt.Sprintf("toolu_%d", s.n), "tool_input": in}
	s.hook("PreToolUse", c)
	return c
}

func (s *session) end(c map[string]any, res map[string]any) {
	c["tool_response"] = res
	s.hook("PostToolUse", c)
}

func (s *session) shell(cmd string, env ...string) (string, error) {
	x := exec.Command("bash", "-c", cmd)
	x.Dir, x.Env = s.dir, append(os.Environ(), env...)
	x.WaitDelay = 100 * time.Millisecond
	out, err := x.Output()
	return strings.TrimRight(string(out), "\n"), err
}

func (s *session) bash(cmd string, env ...string) {
	s.t.Helper()
	c := s.call("Bash", map[string]any{"command": cmd})
	out, err := s.shell(cmd, env...)
	if x := (*exec.ExitError)(nil); err != nil && asExit(err, &x) {
		c["error"] = "Exit code 1\n" + out
		s.hook("PostToolUseFailure", c)
		return
	}
	s.end(c, map[string]any{"stdout": out, "stderr": ""})
}

func asExit(err error, x **exec.ExitError) bool { e, ok := err.(*exec.ExitError); *x = e; return ok }

func (s *session) put(name, text string) {
	f := filepath.Join(s.dir, name)
	os.MkdirAll(filepath.Dir(f), 0o755)
	if err := os.WriteFile(f, []byte(text), 0o644); err != nil {
		s.t.Fatal(err)
	}
}

func (s *session) get(name string) string {
	b, _ := os.ReadFile(filepath.Join(s.dir, name))
	return string(b)
}

func (s *session) git(a ...string) {
	s.t.Helper()
	c := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@localhost"}, a...)...)
	c.Dir = s.dir
	if out, err := c.CombinedOutput(); err != nil {
		s.t.Fatalf("git %v: %s", a, out)
	}
}

func (s *session) records() []*ledger.Record {
	b, err := os.ReadFile(filepath.Join(s.dir, ".claude", ".omnilog", "log.jsonl"))
	if err != nil {
		s.t.Fatal(err)
	}
	return ledger.Verify(b, ledger.Checks{}).Parsed
}

type opt func(*Options)

// again replays into a new folder. A folder prepared at s.base/again is used as it is.
func (s *session) again(opts ...opt) (*Result, string) {
	s.t.Helper()
	into := filepath.Join(s.base, "again")
	_, err := os.Stat(into)
	o := Options{Records: s.records(), Store: store.Store{Dir: filepath.Join(s.dir, ".claude", ".omnilog", "objects")},
		Into: into, Over: err == nil, Mask: machine.Peek().Mask, Hidden: true, Trace: s.t.Logf}
	for _, f := range opts {
		f(&o)
	}
	r, err := Run(o)
	if err != nil {
		s.t.Fatal(err)
	}
	return r, into
}

func (s *session) same(opts ...opt) (*Result, string) {
	s.t.Helper()
	r, into := s.again(opts...)
	if !r.Match {
		s.t.Fatalf("differs: %+v", r.Differ)
	}
	return r, into
}

// One agent's look may find another agent's edit before that edit's own end is recorded.
// The edit's record then names no file at all.
func TestEditSeenFirstByAnotherCall(t *testing.T) {
	s := record(t)
	s.put("a.txt", "one\ntwo\n")
	s.start()
	in := map[string]any{"file_path": filepath.Join(s.dir, "a.txt"), "old_string": "one", "new_string": "ONE"}
	edit := s.call("Edit", in)
	s.put("a.txt", "ONE\ntwo\n")
	other := s.call("Bash", map[string]any{"command": "echo hi"})
	s.end(edit, map[string]any{"filePath": in["file_path"]})
	s.end(other, map[string]any{"stdout": "hi"})
	w := s.call("Write", map[string]any{"file_path": filepath.Join(s.dir, "b.txt"), "content": "new\n"})
	s.put("b.txt", "new\n")
	other = s.call("Bash", map[string]any{"command": "true"})
	s.end(w, map[string]any{})
	s.end(other, map[string]any{"stdout": ""})
	s.same()
}

// Calls that ran at the same time do so again, in the recorded order of their effects.
func TestCallsAtTheSameTime(t *testing.T) {
	s := record(t)
	s.put("b.txt", "old\n")
	s.start()
	one := "sleep 0.6; cp b.txt seen.txt"
	a := s.call("Bash", map[string]any{"command": one})
	done := make(chan string)
	go func() { out, _ := s.shell(one); done <- out }()
	time.Sleep(150 * time.Millisecond)
	s.bash("echo new > b.txt")
	s.end(a, map[string]any{"stdout": <-done})
	if s.get("seen.txt") != "new\n" {
		t.Skip("this machine is too slow to record it")
	}
	s.same()
}

// A command in the background goes on while the session does, at its own pace. The replay
// has no model to wait for, so it must wait for the command instead.
func TestBackground(t *testing.T) {
	s := record(t)
	s.start()
	cmd := "sleep 1; echo ready > up; for i in 1 2 3; do echo tick $i >> ticks; sleep 0.2; done; echo end > done"
	c := s.call("Bash", map[string]any{"command": cmd, "run_in_background": true})
	x := exec.Command("bash", "-c", cmd)
	x.Dir = s.dir
	x.Start()
	s.end(c, map[string]any{"backgroundTaskId": "b1", "stdout": ""})
	time.Sleep(1200 * time.Millisecond) // the model thinks
	s.bash("cat up > started")          // no loop that waits
	x.Wait()
	s.bash("cp ticks ticks-copy")
	s.hook("SessionEnd", nil)
	if s.get("started") != "ready\n" {
		t.Skip("this machine is too slow to record it")
	}
	s.same()
}

// The same for a process that a command left running by itself.
func TestLeftRunning(t *testing.T) {
	s := record(t)
	s.start()
	s.bash("(sleep 0.5; echo one >> log; sleep 0.5; echo two >> log) >/dev/null 2>&1 &")
	time.Sleep(700 * time.Millisecond)
	s.bash("wc -l < log > n1")
	time.Sleep(700 * time.Millisecond)
	s.bash("wc -l < log > n2")
	if s.get("n1")+s.get("n2") != "1\n2\n" {
		t.Skip("this machine is too slow to record it")
	}
	s.same()
}

const token = "ghp_" + "R8s2kVq0ZtY7nLw3" + "XbC5mHd9JfGa1PeQ6uTo"

// What the log removed from a starting file is in the repository's own history.
func TestValuesFromHistory(t *testing.T) {
	s := record(t)
	s.put("conf.py", "TOKEN = '"+token+"'\n")
	s.git("init", "-q")
	s.git("add", "-A")
	s.git("commit", "-qm", "start")
	s.start()
	s.bash("cksum < conf.py > sum; wc -c < conf.py > size")
	os.MkdirAll(filepath.Join(s.base, "again"), 0o755)
	if out, err := exec.Command("cp", "-r", filepath.Join(s.dir, ".git"), filepath.Join(s.base, "again", ".git")).CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	if r, into := s.same(); r.Loose != 0 {
		t.Error("a value was taken without its fingerprint")
	} else if b, _ := os.ReadFile(filepath.Join(into, "conf.py")); !strings.Contains(string(b), token) {
		t.Errorf("%s", b)
	}
}

// Without the value, a script that knows tokens by their form must know the stand-in too;
// what depends on the value itself differs, unless somebody hands the value over.
func TestStandIn(t *testing.T) {
	s := record(t)
	s.put(".env", "API_TOKEN="+token+"\n")
	s.start()
	s.bash("sed -E 's/ghp_[A-Za-z0-9]{36}/***/' .env > masked")
	s.same()
	s.bash("cksum < .env > sum")
	os.RemoveAll(filepath.Join(s.base, "again"))
	if r, _ := s.again(); r.Match || len(r.Differ) != 1 || r.Differ[0].Path != "sum" {
		t.Errorf("a digest of an unknown value: %+v", r.Differ)
	}
	os.RemoveAll(filepath.Join(s.base, "again"))
	s.same(func(o *Options) { o.Known = []byte("API_TOKEN=" + token + "\n") })
}

// A random value that looks like a secret is never shown as matching for sure.
func TestRandomSecretIsNotHidden(t *testing.T) {
	s := record(t)
	s.start()
	s.bash("echo \"ghp_$(head -c 64 /dev/urandom | base64 | tr -dc A-Za-z0-9 | head -c 36)\" > new.key")
	r, _ := s.again()
	if len(r.Unsure) != 1 || r.Unsure[0].Path != "new.key" || r.Unsure[0].Got == "" {
		t.Errorf("%+v", r)
	}
}

// A commit's name holds its time. The replay gives git the recorded one, and where a name
// still differs, later commands that say it are changed to match.
func TestCommits(t *testing.T) {
	s := record(t)
	s.put("a", "1\n")
	s.git("init", "-q")
	s.git("config", "user.name", "t")
	s.git("config", "user.email", "t@localhost")
	s.git("add", "-A")
	s.git("commit", "-qm", "start")
	if out, err := exec.Command("cp", "-r", s.dir, filepath.Join(s.base, "again")).CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	s.start()
	s.bash("echo 2 > a; git commit -qam two; sleep 1.1; echo 3 > a; git commit -qam three; git rev-parse HEAD > head")
	head, _ := s.shell("git rev-parse HEAD")
	prev, _ := s.shell("git rev-parse HEAD~1")
	at3, _ := s.shell("git log -1 --format=%ct")
	at2, _ := s.shell("git log -1 --format=%ct HEAD~1")
	s.bash("git reset -q --hard " + prev[:9])
	give := func(id2, id3 string) opt {
		return func(o *Options) {
			for _, r := range o.Records {
				if r.Event == "call.end" && r.Call == "toolu_1" {
					r.Info = map[string]any{"commits": []any{map[string]any{"commit": id2, "at": json.Number(at2)}, map[string]any{"commit": id3, "at": json.Number(at3)}}}
				}
			}
		}
	}
	s.same(give(prev, head))
	// As if they had been signed: other names, and the second command says one of them.
	os.RemoveAll(filepath.Join(s.base, "again"))
	exec.Command("cp", "-r", s.dir, filepath.Join(s.base, "again")).Run()
	c := exec.Command("git", "reset", "-q", "--hard", prev+"~1")
	c.Dir = filepath.Join(s.base, "again")
	c.Run()
	other := strings.Repeat("e", 40)
	r, into := s.again(give(other, strings.Repeat("d", 40)), func(o *Options) {
		for _, r := range o.Records {
			if in, _ := r.Input.(map[string]any); in != nil && r.Call == "toolu_2" {
				in["command"] = "git reset -q --hard " + other[:9]
			}
		}
	})
	if b, _ := os.ReadFile(filepath.Join(into, "a")); string(b) != "2\n" {
		t.Errorf("a holds %q: %+v", b, r.Differ)
	}
}

// Claude Code's shell has functions of its own in place of grep and find.
func TestShellSetUp(t *testing.T) {
	s := record(t)
	s.put("f", "x\n")
	s.start()
	set := "function grep { echo own; }\nset -o monitor\n"
	s.bash(set + "eval 'grep x f > out'")
	st := store.Store{Dir: filepath.Join(s.dir, ".claude", ".omnilog", "objects")}
	h, err := st.Put([]byte(set + "export MARK=\"it's\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	s.same(func(o *Options) {
		for _, r := range o.Records {
			if r.Event == "call.start" {
				r.Info = map[string]any{"shell": map[string]any{"$object": h}}
				r.Input.(map[string]any)["command"] = `test "$MARK" = "it's" && grep x f > out`
			}
		}
	})
}

// Languages, time zones and the like come from the record, not from this machine.
func TestEnvironment(t *testing.T) {
	s := record(t)
	s.start()
	t.Setenv("TZ", "Asia/Tokyo")
	s.bash("echo \"$TZ\" > tz; echo \"${LC_ALL-none}\" > lc", "LC_ALL=")
	os.Unsetenv("TZ")
	t.Setenv("LC_ALL", "C")
	s.same(func(o *Options) {
		for _, r := range o.Records {
			if r.Event == "session.start" {
				r.Info["env"] = map[string]any{"TZ": "Asia/Tokyo", "LC_ALL": ""}
			}
		}
	})
}

func TestEmptyFoldersAndLogFolder(t *testing.T) {
	s := record(t)
	os.MkdirAll(filepath.Join(s.dir, "logs", "deep"), 0o755)
	s.start()
	s.bash("echo x > logs/deep/x; ls -A > list")
	s.same(func(o *Options) {
		for _, r := range o.Records {
			if r.Event == "session.start" {
				r.Info["empty"] = []any{"logs/deep"}
			}
		}
	})
}

// Claude Code keeps long outputs in a file of its own, and says where.
func TestLongOutputFile(t *testing.T) {
	s := record(t)
	s.start()
	f := filepath.Join(s.base, "tool-results", "x.txt")
	c := s.call("Bash", map[string]any{"command": "seq 1 9000"})
	s.end(c, map[string]any{"stdout": "1\n2", "persistedOutputPath": f})
	os.MkdirAll(filepath.Dir(f), 0o755)
	out, _ := s.shell("seq 1 9000")
	os.WriteFile(f, []byte(out+"\n"), 0o644)
	s.bash("cksum < " + f + " > sum")
	os.RemoveAll(filepath.Dir(f))
	s.same()
}

// A same-sized edit in the same second must not leave Python with its old compiled copy.
func TestPythonCache(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3")
	}
	t.Setenv("PYTHONDONTWRITEBYTECODE", "")
	s := record(t)
	s.start()
	for i := 1; i < 4; i++ {
		s.bash(fmt.Sprintf("echo 'x = %d' > m.py; %s -c 'import m; print(m.x)' >> out", i, py))
		time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(1010 * time.Millisecond)))
	}
	if s.get("out") != "1\n2\n3\n" {
		t.Fatalf("recorded %q", s.get("out"))
	}
	s.same()
}

// What changed between two runs of one session shows only in the second start's list.
func TestResumedSession(t *testing.T) {
	s := record(t)
	s.put("a", "1\n")
	s.put("gone", "x\n")
	s.start()
	s.bash("cp a b")
	s.hook("SessionEnd", nil)
	s.put("a", "by hand\n")
	os.Remove(filepath.Join(s.dir, "gone"))
	s.hook("SessionStart", map[string]any{"source": "resume"})
	s.bash("cp a c")
	s.hook("SessionEnd", nil)
	s.same()
}

// The tool matches \n in a file with \r\n.
func TestEditInCRLF(t *testing.T) {
	p := &player{sec: secrets{value: map[string]string{}}}
	f := filepath.Join(t.TempDir(), "f")
	os.WriteFile(f, []byte("a\r\nb\r\nc\r\n"), 0o644)
	if err := p.edit(f, map[string]any{"old_string": "a\nb", "new_string": "a\nB\nb"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(f); string(b) != "a\r\nB\r\nb\r\nc\r\n" {
		t.Errorf("%q", b)
	}
}

func TestAmpersand(t *testing.T) {
	for c, want := range map[string]bool{"server &": true, "a & b": true, "(a; b) >/dev/null 2>&1 &": true, "a && b": false,
		"a >&2": false, "a &> f": false, "a 2>&1 | b": false, "nohup x &\necho": true} {
		if ampersand().MatchString(c) != want {
			t.Errorf("%q: %v", c, !want)
		}
	}
}

func TestFormed(t *testing.T) {
	id := "0a1b2c3d4e5f"
	for form, want := range map[string]string{"|hex|32": "0a1b2c3d4e5f0a1b2c3d4e5f0a1b2c3d", "sk-ant-|alnum|30": "sk-ant-0a1b2c3d4e5fStandIn0a1b",
		"|digit|20": "01122334455601122334", "|hex|5": "", "junk": "", "": ""} {
		if got := formed(form, id); got != want {
			t.Errorf("%q: %q", form, got)
		}
	}
}

// Commands that list everything list the log's folder as it was at that moment.
func TestListsTheLogFolder(t *testing.T) {
	s := record(t)
	s.put("a", "1\n")
	s.start()
	s.bash("find . -type f | sort > ../list; mv ../list files; wc -l < .claude/.omnilog/log.jsonl > n")
	s.bash("echo more > b; find . -type f | grep -v lock | sort > ../list; mv ../list files2")
	s.hook("SessionEnd", nil)
	r, into := s.again(func(o *Options) { o.Log = filepath.Join(s.dir, ".claude", ".omnilog", "log.jsonl") })
	if !r.Match {
		b, _ := os.ReadFile(filepath.Join(into, "files2"))
		t.Errorf("listed then:\n%s\nnow:\n%s", s.get("files2"), b)
	}
}

// What a command in the background wrote is never replaced by what the record has.
func TestBackgroundDifferenceIsNotHidden(t *testing.T) {
	s := record(t)
	s.start()
	cmd := "date +%s%N > stamp"
	c := s.call("Bash", map[string]any{"command": cmd, "run_in_background": true})
	s.end(c, map[string]any{"backgroundTaskId": "b1"})
	s.shell(cmd)
	s.bash("true")
	time.Sleep(50 * time.Millisecond)
	if r, _ := s.again(); r.Match || r.Applied != 0 {
		t.Errorf("%+v", r)
	}
}

// A session reads a process number or a temporary folder's name and types it again later.
func TestNamesGivenByChance(t *testing.T) {
	s := record(t)
	s.start()
	s.bash("d=$(mktemp -d); echo \"made $d\"; (while :; do echo tick; sleep 0.1; done) > ticks 2>/dev/null & echo pid $!")
	var made, pid string
	for _, r := range s.records() {
		if m, _ := r.Result.(map[string]any); m != nil {
			w := strings.Fields(m["stdout"].(string))
			made, pid = w[1], w[3]
		}
	}
	defer os.RemoveAll(made)
	s.bash("echo x > " + made + "/f && cp " + made + "/f f; echo " + pid + " > number")
	s.bash("kill " + pid + "; sleep 0.2; echo end > ticks")
	time.Sleep(300 * time.Millisecond)
	s.bash("true")
	s.same()
}

func TestAlias(t *testing.T) {
	a := &alias{}
	a.learn("pid 25212 port 8080\nin /tmp/tmp.AAA", "pid 47 port 8080\nin /tmp/tmp.BBB")
	a.learn("1 0 systemd\n25300 1 node server.js\n9 9 x", "61 1 node server.js")
	for in, want := range map[string]string{
		"kill 25300":                       "kill 61",
		"kill -9 25212; echo 25212":        "kill -9 47; echo 25212",
		"cat /proc/25212/status":           "cat /proc/47/status",
		"tail --pid=25212 -f x":            "tail --pid=47 -f x",
		"ls /tmp/tmp.AAA/x && seq 25212":   "ls /tmp/tmp.BBB/x && seq 25212",
		"curl localhost:8080 && kill 8080": "curl localhost:8080 && kill 8080",
	} {
		if got := a.put(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestLearnFromText(t *testing.T) {
	s := &secrets{mask: []byte("k"), value: map[string]string{}}
	s.learn([]byte("A='one two'\nexport B=three3\nDB_URL=postgres://me:pass-9@host/db\nkey: v4luev4lue\n"))
	for _, v := range []string{"one two", "three3", "pass-9", "v4luev4lue"} {
		if s.value[redact.ID(s.mask, v)] != v {
			t.Errorf("%q was not learned", v)
		}
	}
}

// Windows gets its commands this way; the way itself can be tested anywhere.
func TestCommandFromFile(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	want := "a\\b \"c\" 'd' * $HOME ? \\\"e\n\n" + strings.Repeat("long ", 20000)
	c := fromFile(bash, "cat <<'EOF'\n"+want+"\nEOF\nexit 3")
	out, _ := c.Output()
	if string(out) != want+"\n" || c.ProcessState.ExitCode() != 3 {
		t.Errorf("exit %d, %d bytes: %.80q", c.ProcessState.ExitCode(), len(out), out)
	}
}
