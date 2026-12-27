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
	fmt.Fprintln(os.Stderr, "omnilog:", err)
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

// verify exits 0 when the log is intact, 1 when it was altered, 2 when it cannot be read.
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
	data, rerr := os.ReadFile(t.Log)
	m := machine.Peek()
	c := ledger.Checks{Pub: *pub, At: machine.Place(t.Log), Head: m.Head(t.Log), Object: store.Store{Dir: filepath.Join(t.Dir, "objects")}.Check}
	if rerr != nil && c.Head == nil {
		return fail(rerr)
	}
	mine := false
	if c.Pub == "" && c.Head != nil {
		c.Pub, mine = m.Pub(), true // this machine wrote it, so its key must have signed it
	}
	if *anchors != "" {
		b, err := os.ReadFile(*anchors)
		if err != nil {
			return fail(err)
		}
		c.Points = anchor.Decode(b, "the fingerprint in "+*anchors)
	}
	rep := ledger.Verify(data, c)
	if t.Anchor != "" && *anchors == "" && rep.Log != "" {
		ps, err := anchor.Fetch(t.Project, t.Anchor)
		if err != nil {
			rep.Notes = append(rep.Notes, "the outside fingerprint could not be read: "+err.Error())
		} else {
			c.Points = ps
			rep = ledger.Verify(data, c)
		}
	}
	if *asJSON {
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(b))
	} else {
		fmt.Print(view.Report(rep, mine))
	}
	if !rep.OK() {
		return 1
	}
	return 0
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
