package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jagp/omnilog/internal/anchor"
	"github.com/jagp/omnilog/internal/ledger"
	"github.com/jagp/omnilog/internal/machine"
	"github.com/jagp/omnilog/internal/scope"
	"github.com/jagp/omnilog/internal/store"
	"github.com/jagp/omnilog/internal/view"
	"github.com/jagp/omnilog/internal/watch"
)

// logArg finds the log a command means: its argument (a file or a project folder), or the
// current project's.
func logArg(fs *flag.FlagSet) (scope.Target, error) {
	wd, _ := os.Getwd()
	t, _ := scope.Resolve(wd)
	if a := fs.Arg(0); a != "" {
		a, _ = filepath.Abs(a)
		if st, err := os.Stat(a); err == nil && st.IsDir() {
			for _, c := range []string{filepath.Join(a, "log.jsonl"), filepath.Join(a, ".claude", ".omnilog", "log.jsonl")} {
				if _, err := os.Stat(c); err == nil {
					a = c
					break
				}
			}
		}
		t.Log, t.Dir = a, scope.AuxDir(a)
	}
	st, err := os.Stat(t.Log)
	if err == nil && st.IsDir() {
		err = fmt.Errorf("%s holds no omnilog log", t.Log)
	}
	return t, err
}

func fail(err error) int {
	fmt.Fprintln(os.Stderr, "omnilog:", clean(err))
	return 2
}

func show(args []string) int {
	fs := flag.NewFlagSet("show", flag.ExitOnError)
	session := fs.String("session", "", "only this session (the start of its id is enough)")
	asJSON := fs.Bool("json", false, "print the records themselves")
	n := fs.Int("n", 0, "only the last n records")
	fs.Parse(args)
	t, err := logArg(fs)
	if err != nil {
		return fail(err)
	}
	b, err := os.ReadFile(t.Log)
	if err != nil {
		return fail(err)
	}
	var out []string
	for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		r, ok := ledger.Parse([]byte(l))
		if ok && !strings.HasPrefix(r.Session, *session) {
			continue
		}
		switch {
		case *asJSON:
			out = append(out, l)
		case !ok:
			out = append(out, "  (a line that is not a record)")
		default:
			if s := view.Line(r); s != "" {
				out = append(out, s)
			}
		}
	}
	if *n > 0 && len(out) > *n {
		out = out[len(out)-*n:]
	}
	fmt.Println(strings.Join(out, "\n"))
	return 0
}

// verify exits 0 when the log is intact, 1 when it was altered, and 2 when that cannot be
// told: the log cannot be read, or the outside fingerprint that is set up did not help.
func verify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	anchors := fs.String("anchors", "", "a file of fingerprints kept outside the log (one JSON object per line)")
	pub := fs.String("pub", "", "the signing key you trust (default: this machine's)")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	fs.Parse(args)
	t, err := logArg(fs)
	if err != nil && t.Log == "" {
		return fail(err)
	}
	// What the log is compared with is read first: hooks may be adding to it right now.
	m := machine.Peek()
	st := store.Store{Dir: filepath.Join(t.Dir, "objects")}
	c := ledger.Checks{Pub: *pub, At: machine.Place(t.Log), Head: m.Head(t.Log), Object: st.Check, Aside: map[string]bool{},
		Elsewhere: func(name string) bool { return m.Elsewhere(name, t.Log) },
		Tree: func(h string) (names []string) {
			if b, err := st.Get(h); err == nil {
				for _, e := range watch.Decode(b) {
					if !e.Big {
						names = append(names, e.Hash)
					}
				}
			}
			return
		}}
	unread := ""
	if *anchors != "" {
		b, err := os.ReadFile(*anchors)
		if err != nil {
			return fail(err)
		}
		c.Points = anchor.Decode(b, "the fingerprint in "+*anchors)
	} else if t.Anchor != "" {
		if c.Points, err = anchor.Fetch(t.Project, t.Anchor); err != nil {
			unread = "it could not be read: " + clean(err)
		}
	}
	data, rerr := os.ReadFile(t.Log)
	known := *anchors != "" && len(c.Points) > 0
	for _, p := range c.Points {
		known = known || p.At == c.At
	}
	if rerr != nil && c.Head == nil && !known {
		return fail(rerr)
	}
	first, _ := opening(data)
	isCopy := false
	if first != nil {
		name, _ := first.Info["log"].(string)
		own, from := m.Find(name, t.Log)
		if own != nil && (c.Head == nil || c.Head.Log != name && m.Elsewhere(c.Head.Log, t.Log)) {
			c.Head = own // the project was moved here since its last record
			if from != "" && ledger.FirstName(from) == name {
				c.Head, isCopy = nil, true // no: it was copied, and the note is the other one's
			}
		}
	}
	mine := c.Head != nil || first != nil && first.Info["pub"] == m.Pub() && m.Pub() != ""
	if c.Pub == "" && mine {
		c.Pub = m.Pub() // this machine wrote it, so its key must have signed it
	}

	// An older log, written with another key, may stand beside this one.
	var older []string
	var olderReps []*ledger.Report
	for r := first; r != nil; {
		after, _ := r.Info["after"].(map[string]any)
		r = nil
		file, _ := after["file"].(string)
		name, _ := after["log"].(string)
		if file == "" || filepath.Base(file) != file || c.Aside[name] {
			break
		}
		c.Aside[name] = true
		b, _ := os.ReadFile(filepath.Join(filepath.Dir(t.Log), file))
		o := c
		o.Pub, o.At, o.Points = "", "", nil // its own key; where it stood is this log's place now
		o.Head = &ledger.Point{Log: name, Hash: str(after["hash"])}
		fmt.Sscan(fmt.Sprint(after["seq"]), &o.Head.Seq)
		for _, p := range c.Points {
			// A copy ends where it was made; the log it was copied from went on.
			if p.Log == name && (after["copied"] != true || p.Seq <= o.Head.Seq) {
				o.Points = append(o.Points, p)
			}
		}
		older, olderReps = append(older, file), append(olderReps, ledger.Verify(b, o))
		r, _ = opening(b)
	}

	rep := ledger.Verify(data, c)
	if isCopy {
		if _, from := m.Find(rep.Log, t.Log); ledger.Holds(from, rep.Last.Hash) {
			rep.Notes = append(rep.Notes, "it is a copy of the log at "+from)
		} else {
			rep.Problems = append(rep.Problems, ledger.Problem{Kind: "note", Text: "it looks like a copy of the log at " + from + ", but its last record is not in that one"})
		}
	} else if mine && c.Head == nil {
		rep.Problems = append(rep.Problems, ledger.Problem{Kind: "note", Text: "this machine signed the log, but its own note of where the log ended is gone"})
	}
	for i, o := range olderReps {
		if o.Pub == m.Pub() && o.Pub != "" {
			rep.Notes = append(rep.Notes, fmt.Sprintf("it follows %s, a copy of an older log of this machine (%d records), checked too", older[i], o.Records))
		} else {
			rep.Notes = append(rep.Notes, fmt.Sprintf("it follows %s, an older log signed with another key (%d records): it is whole in itself, but nothing here vouches for that key", older[i], o.Records))
		}
		for _, p := range o.Problems {
			p.Line, p.Text = 0, older[i]+": "+p.Text
			rep.Problems = append(rep.Problems, p)
		}
	}
	if unread != "" {
		rep.Unconfirmed = unread
	}
	if f := m.Late(t.Log); f != "" {
		if st, err := os.Stat(f); err == nil && st.Size() > 0 {
			rep.Notes = append(rep.Notes, "some events could not be written when they happened; they wait in "+f+" and go into the log with the next one")
		}
	}
	lateN, missing := 0, 0
	for _, r := range rep.Parsed {
		if r.Event == "late" {
			lateN++
		}
		if u, ok := r.Info["unrecorded"].([]any); ok {
			missing += len(u)
		}
	}
	if lateN > 0 {
		rep.Notes = append(rep.Notes, fmt.Sprintf("%d event(s) were recorded late, after omnilog could not write", lateN))
	}
	if missing > 0 {
		rep.Notes = append(rep.Notes, fmt.Sprintf("%d call(s) in Claude Code's own transcript never reached omnilog (calls that Claude Code itself refused count here too)", missing))
	}
	if *asJSON {
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(b))
	} else {
		fmt.Print(view.Report(rep, mine))
	}
	switch {
	case !rep.OK():
		return 1
	case rep.Unconfirmed != "":
		return 2
	}
	return 0
}

func str(v any) string { s, _ := v.(string); return s }

func opening(data []byte) (*ledger.Record, bool) {
	line, _, _ := strings.Cut(string(data[:min(len(data), 1<<20)]), "\n")
	return ledger.Parse([]byte(line))
}

func anchorCmd(args []string) int {
	fs := flag.NewFlagSet("anchor", flag.ExitOnError)
	to := fs.String("to", "", "where to send it: git, git:<remote>, dir:<folder>, https://..., cmd:<command>")
	fs.Parse(args)
	t, err := logArg(fs)
	if err != nil {
		return fail(err)
	}
	if *to != "" {
		t.Anchor = *to
	}
	b, err := os.ReadFile(t.Log)
	if err != nil {
		return fail(err)
	}
	rep := ledger.Verify(b, ledger.Checks{})
	rep.Last.At = machine.Place(t.Log)
	p, _ := json.Marshal(rep.Last)
	fmt.Println(string(p))
	if t.Anchor == "" {
		fmt.Fprintln(os.Stderr, "No outside place is set. Keep the line above somewhere else, or set `anchor:` (see README).")
		return 0
	}
	if err := anchor.Now(t.Project, t.Anchor, rep.Last); err != nil {
		return fail(err)
	}
	fmt.Fprintln(os.Stderr, "Sent to", t.Anchor)
	return 0
}

func status(args []string) int {
	wd, _ := os.Getwd()
	t, ok := scope.Resolve(wd)
	if !ok {
		return fail(fmt.Errorf("%s is not a folder", t.Project))
	}
	m := machine.Peek()
	fmt.Println("project   ", t.Project)
	fmt.Println("log       ", t.Log)
	if t.Off {
		fmt.Println("logging    off:", t.Why)
	} else {
		fmt.Println("logging    on")
	}
	if h := m.Head(t.Log); h != nil {
		fmt.Printf("last       record %d, %s\n", h.Seq, h.Hash)
	}
	if p := m.Pub(); p != "" {
		fmt.Println("signed by ", p)
	}
	if t.Anchor != "" {
		fmt.Println("outside    ", t.Anchor)
	} else {
		fmt.Println("outside    nowhere: someone with your account could rewrite the whole log unseen")
	}
	return 0
}
