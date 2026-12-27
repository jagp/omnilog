// Package scope decides where the log goes. Who wins, highest first:
// OMNILOG_ENABLED=off > OMNILOG_FILE > `enabled: false` > `scope:`.
package scope

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/jagp/omnilog/internal/machine"
	"github.com/jagp/omnilog/internal/safe"
)

type Target struct {
	Project string // the project whose files are watched
	Log     string // the ledger
	Dir     string // everything beside it: stored contents, index, lock
	Off     bool   // logging is off; Log still says where it would be
	Why     string
	Anchor  string
}

type config struct {
	scope, path, anchor string
	enabled             *bool
	set                 bool // a scope was given
}

func toBool(v string) *bool {
	t, f := true, false
	switch strings.ToLower(strings.Trim(strings.TrimSpace(v), `"'`)) {
	case "false", "off", "no", "0", "disabled":
		return &f
	case "true", "on", "yes", "1", "enabled":
		return &t
	}
	return nil
}

// read honours keys only inside the frontmatter fence; a file with no fence is read whole.
func read(p string) config {
	c := config{scope: "per-project"}
	b, err := safe.Read(p, 1<<20)
	if err != nil {
		return c
	}
	lines := strings.Split(strings.TrimPrefix(string(b), "\ufeff"), "\n")
	if strings.TrimSpace(lines[0]) == "---" {
		for i := 1; i < len(lines); i++ {
			if strings.TrimSpace(lines[i]) == "---" {
				lines = lines[1:i]
				break
			}
		}
	}
	for _, l := range lines {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if v == "" {
			continue
		}
		switch strings.TrimSpace(k) {
		case "scope":
			c.scope, c.set = strings.ToLower(strings.Fields(v)[0]), true
		case "path":
			c.path = v
		case "enabled":
			c.enabled = toBool(strings.Fields(v)[0])
		case "anchor":
			c.anchor = v
		}
	}
	return c
}

// Resolve finds the target for a hook that runs in cwd. ok is false when there is no
// project to log for (a stale CLAUDE_PROJECT_DIR).
func Resolve(cwd string) (t Target, ok bool) {
	t.Project = os.Getenv("CLAUDE_PROJECT_DIR")
	if t.Project == "" {
		t.Project = cwd
	}
	if t.Project == "" {
		t.Project, _ = os.Getwd()
	}
	if st, err := os.Stat(t.Project); err != nil || !st.IsDir() {
		return t, false
	}
	t.Project = filepath.Clean(t.Project)
	c := read(filepath.Join(t.Project, ".claude", "omnilog.local.md"))
	user := read(filepath.Join(machine.ConfigDir(), "omnilog.local.md"))

	// A project's own file may come with the repository, so it gets no say in where on this
	// machine omnilog writes or what it runs: `path:` and every place but the project's own
	// origin count only in the user's own file.
	t.Anchor = user.anchor
	if t.Anchor == "" && c.anchor == "git" {
		t.Anchor = c.anchor
	}
	if a := strings.TrimSpace(os.Getenv("OMNILOG_ANCHOR")); a != "" {
		t.Anchor = a
	}

	t.Log = filepath.Join(t.Project, ".claude", ".omnilog", "log.jsonl")
	if !c.set && user.set {
		c.scope = user.scope
	}
	if c.scope == "global" {
		t.Log = filepath.Join(machine.ConfigDir(), "omnilog", "global.jsonl")
		if user.path != "" {
			t.Log = user.path
		}
	}
	if f := strings.TrimSpace(os.Getenv("OMNILOG_FILE")); f != "" {
		t.Log = f
	} else if c.enabled != nil && !*c.enabled {
		t.Off, t.Why = true, "enabled: false in .claude/omnilog.local.md"
	} else if c.enabled == nil && user.enabled != nil && !*user.enabled {
		t.Off, t.Why = true, "enabled: false in the user's omnilog.local.md"
	} else if c.scope == "off" {
		t.Off, t.Why = true, "scope: off in .claude/omnilog.local.md"
	}
	if e := toBool(os.Getenv("OMNILOG_ENABLED")); e != nil && !*e {
		t.Off, t.Why = true, "OMNILOG_ENABLED is off"
	}
	// omnilog 1.x wrote Markdown. Its files are left as they are; the ledger sits beside.
	if strings.EqualFold(filepath.Ext(t.Log), ".md") {
		t.Log = t.Log[:len(t.Log)-3] + ".jsonl"
	}
	if !filepath.IsAbs(t.Log) {
		t.Log = filepath.Join(t.Project, t.Log)
	}
	t.Dir = AuxDir(t.Log)
	return t, true
}

// AuxDir is the folder for a log's stored contents.
func AuxDir(log string) string {
	if d := filepath.Dir(log); filepath.Base(d) == ".omnilog" {
		return d
	}
	return log + ".d"
}
