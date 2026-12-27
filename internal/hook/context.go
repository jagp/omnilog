package hook

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/jagp/omnilog/internal/redact"
	"github.com/jagp/omnilog/internal/safe"
)

// known collects values that are secret because of where they live: this process's
// environment (which Claude Code's own commands inherit) and the project's .env files.
func known(project string) []redact.Known {
	var out []redact.Known
	add := func(k, v string) {
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if len(v) >= 6 && secretName(k) && !strings.HasPrefix(v, "/") && !strings.HasPrefix(v, "$") && !strings.Contains(v, `:\`) {
			out = append(out, redact.Known{Name: k, Value: v})
		}
	}
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok {
			add(k, v)
		}
	}
	files, _ := filepath.Glob(filepath.Join(project, ".env*"))
	for _, f := range files {
		b, err := safe.Read(f, 1<<20) // some secret managers serve .env as a named pipe
		if err != nil {
			continue
		}
		for sc := bufio.NewScanner(bytes.NewReader(b)); sc.Scan(); {
			if k, v, ok := strings.Cut(sc.Text(), "="); ok {
				add(strings.TrimPrefix(strings.TrimSpace(k), "export "), v)
			}
		}
	}
	return out
}

func secretName(k string) bool {
	k = strings.ToUpper(k)
	if k == "PWD" || k == "OLDPWD" || strings.HasSuffix(k, "_FILE") || strings.HasSuffix(k, "_PATH") || strings.HasSuffix(k, "_SOCK") {
		return false
	}
	for _, w := range []string{"KEY", "TOKEN", "SECRET", "PASS", "PWD", "CREDENTIAL", "AUTH", "_PAT", "DSN", "WEBHOOK", "COOKIE", "PRIVATE", "SIGNING", "SALT", "DATABASE_URL", "CONN"} {
		if strings.Contains(k, w) {
			// Numbers and switches (MAX_THINKING_TOKENS=8000, AUTH=true) are not secrets.
			return !strings.Contains(k, "TOKENS") && !strings.HasSuffix(k, "_ID") && !strings.HasSuffix(k, "KEYS_ENABLED")
		}
	}
	return redact.NamesSecret(k)
}

// gitHead reads the commit, branch and origin straight from .git, starting no process.
func gitHead(project string) map[string]any {
	dir := filepath.Join(project, ".git")
	if b, err := safe.Read(dir, 8<<20); err == nil { // a worktree: .git is a file that points on
		p := strings.TrimSpace(strings.TrimPrefix(string(b), "gitdir:"))
		if !filepath.IsAbs(p) {
			p = filepath.Join(project, p)
		}
		dir = p
	}
	b, err := safe.Read(filepath.Join(dir, "HEAD"), 8<<20)
	if err != nil {
		return nil
	}
	out := map[string]any{}
	common := dir
	if c, err := safe.Read(filepath.Join(dir, "commondir"), 8<<20); err == nil {
		common = filepath.Join(dir, strings.TrimSpace(string(c)))
	}
	head := strings.TrimSpace(string(b))
	if ref, ok := strings.CutPrefix(head, "ref: "); ok {
		out["branch"] = strings.TrimPrefix(ref, "refs/heads/")
		head = ""
		if b, err := safe.Read(filepath.Join(common, filepath.FromSlash(ref)), 8<<20); err == nil {
			head = strings.TrimSpace(string(b))
		} else if b, err := safe.Read(filepath.Join(common, "packed-refs"), 8<<20); err == nil {
			for _, l := range strings.Split(string(b), "\n") {
				if h, ok := strings.CutSuffix(strings.TrimSpace(l), " "+ref); ok {
					head = h
				}
			}
		}
	}
	if head != "" {
		out["commit"] = head
	}
	if b, err := safe.Read(filepath.Join(common, "config"), 8<<20); err == nil {
		in := false
		for _, l := range strings.Split(string(b), "\n") {
			l = strings.TrimSpace(l)
			if strings.HasPrefix(l, "[") {
				in = l == `[remote "origin"]`
			} else if k, v, ok := strings.Cut(l, "="); in && ok && strings.TrimSpace(k) == "url" {
				out["origin"] = strings.TrimSpace(v)
			}
		}
	}
	return out
}

type turn struct {
	cost  int64
	calls []string
}

type line struct {
	Type      string `json:"type"`
	RequestID string `json:"requestId"`
	Meta      bool   `json:"isMeta"`
	Message   struct {
		Model   string          `json:"model"`
		Content json.RawMessage `json:"content"`
		Usage   struct {
			Out *int64 `json:"output_tokens"`
		} `json:"usage"`
	} `json:"message"`
}

type segment struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

func (l *line) segments() []segment {
	var s []segment
	json.Unmarshal(l.Message.Content, &s)
	return s
}

func (l *line) toolResult() bool {
	s := l.segments()
	return len(s) > 0 && s[0].Type == "tool_result"
}

// readTurn walks the transcript backward to the prompt that opened this turn, adding up
// the real output tokens (once per API request) and the ids of the calls it made. The
// rules and the evidence for them are in docs/autologging.md, section 2.
// whole reads a subagent's own transcript from its first line.
func readTurn(transcript string, whole bool) (t turn) {
	b, err := safe.Read(transcript, 1<<30)
	if err != nil {
		return
	}
	lines := bytes.Split(b, []byte("\n"))
	get := func(i int) *line {
		// Only user and assistant lines matter; skip the rest without decoding them.
		if !bytes.Contains(lines[i], []byte(`"user"`)) && !bytes.Contains(lines[i], []byte(`"assistant"`)) {
			return nil
		}
		l := &line{}
		if json.Unmarshal(lines[i], l) != nil || (l.Type != "user" && l.Type != "assistant") {
			return nil
		}
		return l
	}
	// An isMeta line belongs to the turn only while a tool call is still open before it.
	open := func(i int) bool {
		for i--; i >= 0; i-- {
			l := get(i)
			if l == nil {
				continue
			}
			if l.Type == "assistant" {
				for _, s := range l.segments() {
					if s.Type == "tool_use" {
						return true
					}
				}
				return false
			}
			if l.toolResult() {
				return true
			}
			if !l.Meta {
				return false
			}
		}
		return false
	}
	paid, ids := map[string]bool{}, map[string]bool{}
	for i := len(lines) - 1; i >= 0; i-- {
		l := get(i)
		if l == nil {
			continue
		}
		if l.Type == "user" {
			if whole || l.toolResult() || (l.Meta && open(i)) {
				continue
			}
			break
		}
		if l.Message.Model == "<synthetic>" {
			continue
		}
		if l.RequestID != "" && l.Message.Usage.Out != nil && !paid[l.RequestID] {
			paid[l.RequestID] = true
			t.cost += *l.Message.Usage.Out
		}
		for _, s := range l.segments() {
			if s.Type == "tool_use" && s.ID != "" && !ids[s.ID] {
				ids[s.ID] = true
				t.calls = append(t.calls, s.ID)
			}
		}
	}
	return
}
