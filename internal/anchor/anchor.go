// Package anchor copies the log's fingerprint (its last record's hash) to a place outside
// the log. That is what makes a complete rewrite visible, even by someone who holds this
// machine's key.
//
//	dir:<folder>      a folder on another machine or a write-once share
//	git  git:<remote> an append-only branch, omnilog-anchors, pushed to a remote
//	https://...       POSTed as JSON (with curl)
//	cmd:<command>     run by the shell with the JSON on stdin
package anchor

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/jagp/omnilog/internal/lazy"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/jagp/omnilog/internal/ledger"
)

const Branch = "omnilog-anchors"

// Later sends the fingerprint from a process of its own, so that nobody waits for it.
func Later(project, dir, where string, p ledger.Point) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	b, _ := json.Marshal(p)
	c := exec.Command(self, "anchor-now", where, string(b))
	c.Dir = project
	log, err := os.OpenFile(filepath.Join(dir, "anchor.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err == nil {
		c.Stdout, c.Stderr = log, log
		defer log.Close()
	}
	detach(c)
	if err := c.Start(); err != nil {
		return err
	}
	return c.Process.Release()
}

// Now sends one fingerprint and waits for the answer.
func Now(project, where string, p ledger.Point) error {
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if !logName().MatchString(p.Log) {
		return fmt.Errorf("%q is not a log's name", p.Log)
	}
	b = append(b, '\n')
	switch {
	case where == "git" || strings.HasPrefix(where, "git:"):
		r, err := remote(where)
		if err != nil {
			return err
		}
		return pushGit(project, r, p.Log, b)
	case strings.HasPrefix(where, "dir:"):
		d := strings.TrimPrefix(where, "dir:")
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
		f, err := os.OpenFile(filepath.Join(d, p.Log+".jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = f.Write(b)
		return err
	case strings.HasPrefix(where, "https://"):
		c := exec.Command("curl", "-fsS", "--max-time", "20", "-H", "Content-Type: application/json", "--data-binary", "@-", where)
		c.Stdin = bytes.NewReader(b)
		return run(c)
	case strings.HasPrefix(where, "cmd:"):
		sh := []string{"sh", "-c"}
		if runtime.GOOS == "windows" {
			sh = []string{"cmd", "/C"}
		}
		c := exec.Command(sh[0], sh[1], strings.TrimPrefix(where, "cmd:"))
		c.Dir, c.Stdin = project, bytes.NewReader(b)
		return run(c)
	}
	return fmt.Errorf("unknown anchor %q", where)
}

var logName = lazy.Re(`^[0-9a-f]{16}$`)

var remoteName = lazy.Re(`^[A-Za-z0-9][A-Za-z0-9._/-]*$`)

// remote names a remote that is set up in the project. It never passes on an address or an
// option: git would run a command found in either.
func remote(where string) (string, error) {
	r := strings.TrimPrefix(strings.TrimPrefix(where, "git"), ":")
	if r == "" {
		r = "origin"
	}
	if !remoteName().MatchString(r) {
		return "", fmt.Errorf("%q is not the name of a git remote", r)
	}
	return r, nil
}

func run(c *exec.Cmd) error {
	out, err := c.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %v: %s", c.Args[0], err, bytes.TrimSpace(out))
	}
	return nil
}

func git(project string, in []byte, args ...string) (string, error) {
	c := exec.Command("git", args...)
	c.Dir, c.Stdin = project, bytes.NewReader(in)
	c.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=omnilog", "GIT_AUTHOR_EMAIL=omnilog@localhost",
		"GIT_COMMITTER_NAME=omnilog", "GIT_COMMITTER_EMAIL=omnilog@localhost")
	var errb bytes.Buffer
	c.Stderr = &errb
	out, err := c.Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %v: %s", args[0], err, bytes.TrimSpace(errb.Bytes()))
	}
	return strings.TrimSpace(string(out)), nil
}

// pushGit adds one line to <log>.jsonl on the anchor branch of the remote. It works with
// objects only: the project's files, index and branches are never touched. The remote's
// history then holds every fingerprint, and a push that would drop one is refused.
func pushGit(project, remote, log string, add []byte) error {
	var last error
	for try := 0; try < 4; try++ {
		parent := ""
		if _, err := git(project, nil, "fetch", "-q", "--no-tags", "--", remote, "refs/heads/"+Branch); err == nil {
			parent, _ = git(project, nil, "rev-parse", "FETCH_HEAD")
		}
		name := log + ".jsonl"
		var old []byte
		tree := ""
		if parent != "" {
			c := exec.Command("git", "cat-file", "blob", parent+":"+name)
			c.Dir = project
			old, _ = c.Output()
			ls, err := git(project, nil, "ls-tree", parent)
			if err != nil {
				return err
			}
			for _, l := range strings.Split(ls, "\n") {
				if l != "" && !strings.HasSuffix(l, "\t"+name) {
					tree += l + "\n"
				}
			}
		}
		blob, err := git(project, append(old, add...), "hash-object", "-w", "--stdin")
		if err != nil {
			return err
		}
		id, err := git(project, []byte(tree+"100644 blob "+blob+"\t"+name+"\n"), "mktree")
		if err != nil {
			return err
		}
		args := []string{"commit-tree", id, "-m", "omnilog fingerprint"}
		if parent != "" {
			args = append(args, "-p", parent)
		}
		commit, err := git(project, nil, args...)
		if err != nil {
			return err
		}
		if _, last = git(project, nil, "push", "-q", "--no-verify", "--", remote, commit+":refs/heads/"+Branch); last == nil {
			return nil
		}
	}
	return last
}

// Fetch reads back every fingerprint a place holds, where the place can be read.
func Fetch(project, where string) ([]ledger.Point, error) {
	var b []byte
	switch {
	case where == "git" || strings.HasPrefix(where, "git:"):
		r, err := remote(where)
		if err != nil {
			return nil, err
		}
		if _, err := git(project, nil, "fetch", "-q", "--no-tags", "--", r, "refs/heads/"+Branch); err != nil {
			return nil, err
		}
		names, err := git(project, nil, "ls-tree", "--name-only", "FETCH_HEAD")
		if err != nil {
			return nil, err
		}
		for _, n := range strings.Fields(names) {
			s, err := git(project, nil, "cat-file", "blob", "FETCH_HEAD:"+n)
			if err != nil {
				return nil, err
			}
			b = append(append(b, s...), '\n')
		}
	case strings.HasPrefix(where, "dir:"):
		fs, _ := filepath.Glob(filepath.Join(strings.TrimPrefix(where, "dir:"), "*.jsonl"))
		if len(fs) == 0 {
			return nil, errors.New("it holds none")
		}
		for _, f := range fs {
			s, err := os.ReadFile(f)
			if err != nil {
				return nil, err
			}
			b = append(append(b, s...), '\n')
		}
	default:
		return nil, errors.New("this kind of place cannot be read back; pass its fingerprints with --anchors")
	}
	return Decode(b, "the fingerprint kept in "+where), nil
}

// Decode reads fingerprints, one JSON object per line.
func Decode(b []byte, where string) []ledger.Point {
	var out []ledger.Point
	for _, l := range bytes.Split(b, []byte("\n")) {
		var p ledger.Point
		if json.Unmarshal(l, &p) == nil && len(p.Hash) == 64 {
			p.Where = where
			out = append(out, p)
		}
	}
	return out
}
