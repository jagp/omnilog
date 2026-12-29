package hook

import (
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/jagp/omnilog/internal/machine"
	"github.com/jagp/omnilog/internal/safe"
)

// What a replay needs besides the commands: the environment, the shell's own functions,
// and the times that commits carry.

// setting is the part of the environment that decides what common commands do and print.
// Only these names are recorded: an environment is full of secrets.
func setting() map[string]any {
	out := map[string]any{}
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		switch k {
		case "PATH", "HOME", "SHELL", "USER", "LOGNAME", "LANG", "LANGUAGE", "TZ", "TMPDIR", "CI", "TERM", "COLUMNS", "NO_COLOR", "FORCE_COLOR",
			"SOURCE_DATE_EPOCH", "NODE_ENV", "NODE_PATH", "NODE_OPTIONS", "GOFLAGS", "GOPATH", "GOOS", "GOARCH", "CGO_ENABLED", "RUSTFLAGS",
			"MAKEFLAGS", "CC", "CXX", "CFLAGS", "CXXFLAGS", "LDFLAGS", "JAVA_HOME", "VIRTUAL_ENV":
			out[k] = v
		default:
			if strings.HasPrefix(k, "LC_") || strings.HasPrefix(k, "PYTHON") {
				out[k] = v
			}
		}
	}
	return out
}

// snapshot is the newest shell set-up that Claude Code wrote. It loads that file before
// every command. It holds the person's aliases and functions, and replaces grep and find
// by its own versions, which print and skip other files than the system's.
func snapshot() []byte {
	dir := filepath.Join(machine.ConfigDir(), "shell-snapshots")
	kids, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	name, at := "", int64(0)
	for _, k := range kids {
		if fi, err := k.Info(); err == nil && fi.Mode().IsRegular() && strings.HasPrefix(k.Name(), "snapshot-") && fi.ModTime().UnixNano() > at {
			name, at = k.Name(), fi.ModTime().UnixNano()
		}
	}
	if name == "" {
		return nil
	}
	b, _ := safe.Read(filepath.Join(dir, name), 1<<20)
	return b
}

func reflog(project string) string { return filepath.Join(project, ".git", "logs", "HEAD") }

// knownCommits lists the commits in the last part of git's own history of HEAD.
func knownCommits(project string) (out []string) {
	f := reflog(project)
	n := size(f)
	if n == 0 {
		return nil
	}
	h, err := os.Open(f)
	if err != nil {
		return nil
	}
	defer h.Close()
	const most = 64 << 10
	h.Seek(max(0, n-most), io.SeekStart)
	b, _ := io.ReadAll(io.LimitReader(h, most))
	for _, l := range strings.Split(string(b), "\n") {
		if w := strings.SplitN(l, " ", 3); len(w) == 3 {
			out = append(out, w[0], w[1])
		}
	}
	return out
}

func size(f string) int64 {
	if st, err := os.Stat(f); err == nil && st.Mode().IsRegular() {
		return st.Size()
	}
	return 0
}

// commits lists what git wrote to its own history of HEAD since the file had this size:
// each new commit with its time, on which its name depends. Oldest first.
func commits(project string, since int64) (out []any) {
	f := reflog(project)
	if n := size(f); n <= since || n-since > 1<<20 {
		return nil
	}
	h, err := os.Open(f)
	if err != nil {
		return nil
	}
	defer h.Close()
	h.Seek(since, io.SeekStart)
	b, _ := io.ReadAll(io.LimitReader(h, 1<<20))
	for _, l := range strings.Split(string(b), "\n") {
		who, why, ok := strings.Cut(l, "\t")
		w := strings.Fields(who)
		if !ok || len(w) < 5 || strings.HasPrefix(why, "checkout:") || strings.HasPrefix(why, "reset:") || strings.HasPrefix(why, "clone:") || strings.Contains(why, ": Fast-forward") {
			continue
		}
		if at, err := strconv.ParseInt(w[len(w)-2], 10, 64); err == nil {
			out = append(out, map[string]any{"commit": w[1], "at": at})
		}
	}
	return out
}
