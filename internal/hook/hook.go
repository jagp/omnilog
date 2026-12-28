// Package hook turns one Claude Code hook event into records in the log.
package hook

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/jagp/omnilog/internal/anchor"
	"github.com/jagp/omnilog/internal/ledger"
	"github.com/jagp/omnilog/internal/lock"
	"github.com/jagp/omnilog/internal/machine"
	"github.com/jagp/omnilog/internal/redact"
	"github.com/jagp/omnilog/internal/safe"
	"github.com/jagp/omnilog/internal/scope"
	"github.com/jagp/omnilog/internal/store"
	"github.com/jagp/omnilog/internal/watch"
)

type event struct {
	Session    string         `json:"session_id"`
	Transcript string         `json:"transcript_path"`
	AgentTr    string         `json:"agent_transcript_path"`
	Cwd        string         `json:"cwd"`
	Name       string         `json:"hook_event_name"`
	Model      any            `json:"model"`
	AgentID    string         `json:"agent_id"`
	AgentType  string         `json:"agent_type"`
	Tool       string         `json:"tool_name"`
	Input      map[string]any `json:"tool_input"`
	Response   any            `json:"tool_response"`
	Call       string         `json:"tool_use_id"`
	Error      any            `json:"error"`
	Interrupt  bool           `json:"is_interrupt"`
	MS         json.Number    `json:"duration_ms"`
	Source     string         `json:"source"`
	Reason     string         `json:"reason"`
	StopActive bool           `json:"stop_hook_active"`
}

// These tools cannot change a project file themselves, so their calls need no look at the
// tree. (What an Agent's own calls change is seen on those calls.)
var readOnly = map[string]bool{
	"Read": true, "Grep": true, "Glob": true, "LS": true, "NotebookRead": true, "WebFetch": true,
	"WebSearch": true, "ToolSearch": true, "TodoWrite": true, "TodoRead": true, "Skill": true,
	"Agent": true, "Task": true, "TaskOutput": true, "BashOutput": true, "AskUserQuestion": true,
	"TaskCreate": true, "TaskUpdate": true, "TaskList": true, "TaskGet": true, "SendMessage": true,
	"EnterPlanMode": true, "ExitPlanMode": true,
}

// FileTools change exactly the file they name.
var FileTools = map[string]bool{"Write": true, "Edit": true, "MultiEdit": true, "NotebookEdit": true}

// inline is the longest text kept in the record itself; longer text is stored beside it.
const inline = 4096

// openCall is a call that has started and not ended.
type openCall struct {
	Call    string       `json:"call"`
	Session string       `json:"session"`
	Agent   string       `json:"agent"`
	Writes  bool         `json:"writes,omitempty"`
	Behind  bool         `json:"behind,omitempty"` // returned, but still running in the background
	At      int64        `json:"at"`
	Outside *ledger.File `json:"outside,omitempty"` // a named file that is not watched
	Reflog  int64        `json:"reflog,omitempty"`  // size of git's own history before the call
}

type run struct {
	e     event
	t     scope.Target
	m     *machine.Machine
	w     *ledger.Writer
	st    store.Store
	red   *redact.Redactor
	seen  map[string]string
	calls []openCall
	idx   *watch.Index
	had   bool // an index existed
	note  machine.Note
	place string        // this project, in the note's lists
	early func() opened // the index, being read
	found bool          // the last look changed the index in memory, and no record says so yet
	stale bool          // the index in memory is newer than its file
	alien bool          // the index is not the one omnilog wrote
	wrote bool          // this event's own record is in the log
}

type opened struct {
	x  *watch.Index
	ok bool
}

// soon runs f at once beside the caller, who gets its result, or its panic, by calling the
// function returned.
func soon[T any](f func() T) func() T {
	var v T
	var p any
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { p = recover() }()
		v = f()
	}()
	return func() T {
		<-done
		if p != nil {
			panic(p)
		}
		return v
	}
}

// Handle records one event. It returns an error only for omnilog's own error file: the
// caller always exits 0. An event that cannot be written now is kept for the next hook.
func Handle(raw []byte, app string) (err error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	r := &run{}
	if err := d.Decode(&r.e); err != nil {
		r.e = event{Name: "unreadable"}
		if wd, e := os.Getwd(); e == nil {
			r.t, _ = scope.Resolve(wd)
			r.late(fmt.Errorf("an event of %d bytes could not be read: %w", len(raw), err))
		}
		return err
	}
	if r.e.Name == "" || (strings.HasPrefix(r.e.Name, "Stop") && r.e.StopActive) {
		return nil
	}
	var ok bool
	if r.t, ok = scope.Resolve(r.e.Cwd); !ok {
		return nil
	}
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("panic: %v", p)
		}
		if err != nil && !r.wrote {
			r.late(err)
		}
	}()
	if r.t.Off {
		if _, err := os.Stat(r.t.Log); err != nil {
			return nil // never logged here: leave no trace
		}
	}
	if err := prepare(r.t.Dir, r.t.Log); err != nil {
		return err
	}
	done := lock.Take(filepath.Join(r.t.Dir, "lock"), 10*time.Second)
	if done == nil {
		return errors.New("the log stayed locked by another program")
	}
	defer done()

	r.m = machine.Open()
	r.moved(app)
	// Opening a file costs much more on Windows than reading it, and none of these waits for
	// another: they are read while the log's end is checked.
	red := soon(func() *redact.Redactor {
		r.seen = r.m.Seen()
		return r.redactor(r.seen)
	})
	calls := soon(func() (l []openCall) {
		if b, err := safe.Read(filepath.Join(r.t.Dir, "open.json"), 16<<20); err == nil {
			json.Unmarshal(b, &l)
		}
		return
	})
	if !readOnly[r.e.Tool] && !r.t.Off {
		r.early = soon(func() opened {
			x, ok := watch.Open(r.indexFile(), r.m.Mask...)
			return opened{x, ok}
		})
	}
	r.w = writer(r.m, r.t.Log, app)
	if err := r.w.Begin(); err != nil {
		return err
	}
	if n := r.m.Note(r.w.Last.Log); n != nil {
		r.note = *n
	}
	defer r.leave()
	if err := r.lateNow(); err != nil {
		return err
	}
	if gone, err := r.offSwitch(); gone || err != nil {
		return err
	}
	r.st = store.Store{Dir: filepath.Join(r.t.Dir, "objects")}
	r.red, r.calls = red(), calls()
	defer func() { r.m.Remember(r.seen, r.red.Found()) }()
	return r.dispatch()
}

func writer(m *machine.Machine, log, app string) *ledger.Writer {
	w := &ledger.Writer{Path: log, Key: m.Sign, Pub: m.Pub(), App: app, Head: m.Head(log)}
	w.Name = func(name string) { m.Name(name, log) }
	w.Find = func(name string) (*ledger.Point, string) { return m.Find(name, log) }
	return w
}

// leave writes this machine's note once, with the end of the log and what the index file is
// about to become, and then the index. A crash before the note leaves signed records ahead of
// it; a crash after it leaves an index that the note knows too.
func (r *run) leave() {
	saved := false
	keep := func(lists ...string) {
		r.note.Point = r.w.Last
		if len(lists) == 2 {
			if r.note.Lists == nil {
				r.note.Lists = map[string][2]string{}
			}
			r.note.Lists[r.place] = [2]string{lists[0], lists[1]}
		}
		r.m.SetNote(r.t.Log, r.note)
		saved = true
	}
	if r.stale {
		r.idx.Save(r.indexFile(), func(old, now string) { keep(old, now) })
	}
	if !saved && (r.note.Seq != r.w.Last.Seq || r.note.Hash != r.w.Last.Hash) {
		keep()
	}
	r.w.Close()
}

func (r *run) redactor(seen map[string]string) *redact.Redactor {
	home, _ := os.UserHomeDir()
	ok := []string{r.t.Project, r.e.Cwd, home, os.TempDir(), filepath.Dir(r.t.Log)}
	if real, err := filepath.EvalSymlinks(r.t.Project); err == nil {
		ok = append(ok, real)
	}
	return redact.New(redact.Options{Key: r.m.Mask, Known: known(r.t.Project), Hashes: seen, Safe: ok, Commits: knownCommits(r.t.Project)})
}

// moved marks the end of the old log when a project's record starts to go somewhere else.
func (r *run) moved(app string) {
	old := r.m.Swap(r.t.Project, r.t.Log)
	if old == "" || old == r.t.Log {
		return
	}
	if _, err := os.Stat(old); err != nil || prepare(scope.AuxDir(old), old) != nil {
		return
	}
	done := lock.Take(filepath.Join(scope.AuxDir(old), "lock"), time.Second)
	if done == nil {
		return
	}
	defer done()
	w := writer(r.m, old, app)
	if w.Begin() != nil {
		return
	}
	defer w.Close()
	w.Append(&ledger.Record{Event: "log.off", Session: r.e.Session, Info: map[string]any{"why": "this project's record now goes to another log"}})
	n := machine.Note{}
	if was := r.m.Note(w.Last.Log); was != nil {
		n = *was
	}
	n.Point = w.Last
	r.m.SetNote(old, n)
}

// late keeps an event that could not be recorded, so that the next hook records it.
func (r *run) late(why error) {
	defer func() { recover() }()
	if r.t.Log == "" || r.t.Off {
		return
	}
	if r.m == nil {
		r.m = machine.Open()
	}
	f := r.m.Late(r.t.Log)
	if f == "" {
		return
	}
	red := r.redactor(nil)
	in := red.Value(map[string]any(r.e.Input))
	b, _ := json.Marshal(map[string]any{"at": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"), "event": r.e.Name, "session": r.e.Session,
		"agent": r.e.AgentID, "call": r.e.Call, "tool": r.e.Tool, "input": in, "why": red.Text(why.Error())})
	if len(b) > 1<<20 {
		b, _ = json.Marshal(map[string]any{"event": r.e.Name, "session": r.e.Session, "call": r.e.Call, "tool": r.e.Tool, "why": "too large to keep"})
	}
	os.MkdirAll(filepath.Dir(f), 0o700)
	if st, err := os.Stat(f); err == nil && st.Size() > 16<<20 {
		return
	}
	if h, err := os.OpenFile(f, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		h.Write(append(b, '\n'))
		h.Close()
	}
}

// lateNow records the events that waited.
func (r *run) lateNow() error {
	f := r.m.Late(r.t.Log)
	b, err := safe.Read(f, 32<<20)
	if err != nil || r.t.Off {
		return nil
	}
	for _, l := range bytes.Split(b, []byte("\n")) {
		var m map[string]any
		d := json.NewDecoder(bytes.NewReader(l))
		d.UseNumber()
		if d.Decode(&m) != nil {
			continue
		}
		str := func(k string) string { s, _ := m[k].(string); return s }
		rec := &ledger.Record{Event: "late", Session: str("session"), Agent: str("agent"), Call: str("call"), Tool: str("tool"), Input: m["input"],
			Info: map[string]any{"event": m["event"], "at": m["at"], "why": m["why"]}}
		if err := r.w.Append(rec); err != nil {
			return err
		}
	}
	return os.Remove(f)
}

// prepare makes the log's folder, and refuses one that is not omnilog's own any more. A
// folder of its own hides itself from git.
func prepare(dir, log string) error {
	if err := safe.Own(dir, true); err != nil {
		return err
	}
	for _, f := range []string{log, filepath.Join(dir, "lock")} {
		if err := safe.Own(f, false); err != nil {
			return err
		}
	}
	if err := safe.Own(filepath.Join(dir, "objects"), true); err != nil {
		return err
	}
	if _, err := os.Stat(dir); err == nil {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(log), 0o700); err != nil {
		return err
	}
	return safe.Write(filepath.Join(dir, ".gitignore"), []byte("*\n"))
}

// offSwitch makes turning the log off leave a mark: one record when it stops, one when it
// starts again. Without it, an agent could switch the log off, act, and switch it back.
func (r *run) offSwitch() (stop bool, err error) {
	mark := filepath.Join(r.t.Dir, "off")
	_, e := os.Stat(mark)
	was := e == nil
	switch {
	case r.t.Off && !was:
		if err = r.w.Append(&ledger.Record{Event: "log.off", Session: r.e.Session, Info: map[string]any{"why": r.t.Why}}); err == nil {
			err = safe.Write(mark, nil)
		}
	case !r.t.Off && was:
		if err = r.w.Append(&ledger.Record{Event: "log.on", Session: r.e.Session}); err == nil {
			err = os.Remove(mark)
		}
	}
	return r.t.Off, err
}

func (r *run) record(event string) *ledger.Record {
	rec := &ledger.Record{Event: event, Session: r.e.Session, Agent: r.e.AgentID, AgentType: r.e.AgentType, Cwd: r.red.Text(r.e.Cwd)}
	if rec.Agent == "" {
		rec.Agent = "main"
	}
	switch m := r.e.Model.(type) {
	case string:
		rec.Model = m
	case map[string]any:
		rec.Model, _ = m["id"].(string)
	}
	return rec
}

func (r *run) append(rec *ledger.Record) error {
	for i := range rec.Files {
		rec.Files[i].Path = r.red.Text(rec.Files[i].Path)
	}
	rec.Secrets = r.red.Hits()
	err := r.w.Append(rec)
	if err == nil {
		// Only now may the index file follow: after a failure the next hook has to find the
		// same changes again.
		r.stale, r.found = r.stale || r.found, false
		r.wrote = r.wrote || rec.Event != "change"
	}
	return err
}

func (r *run) dispatch() error {
	switch r.e.Name {
	case "SessionStart":
		return r.sessionStart(nil)
	case "PreToolUse":
		return r.pre()
	case "PostToolUse", "PostToolUseFailure":
		return r.post()
	case "Stop", "StopFailure":
		return r.stop()
	case "SubagentStop":
		if err := r.outsideChanges(); err != nil {
			return err
		}
		return r.agentEnd()
	case "SessionEnd":
		return r.sessionEnd()
	}
	return nil
}

func (r *run) indexFile() string {
	return filepath.Join(r.t.Dir, "index-"+store.Sum([]byte(r.t.Project))[:12])
}

func (r *run) loadIndex() {
	if r.idx != nil {
		return
	}
	r.place = machine.Place(r.t.Project)
	if r.early != nil {
		o := r.early()
		r.idx, r.had = o.x, o.ok
	} else {
		r.idx, r.had = watch.Open(r.indexFile(), r.m.Mask...)
	}
	was, known := r.note.Lists[r.place]
	if d := r.idx.Digest(); r.had && known && (d == was[0] || d == was[1]) {
		return
	}
	// Not the list this machine wrote. If it did write one, somebody has changed or removed
	// it, perhaps to hide a change. Either way, trust none of it.
	if r.had {
		os.Remove(r.indexFile())
	}
	r.had, r.alien, r.idx = false, known, watch.New(r.m.Mask)
}

// look compares the tree with the index and returns what changed.
func (r *run) look() []ledger.File {
	r.loadIndex()
	skip := ""
	if rel, err := filepath.Rel(r.t.Project, r.t.Dir); err == nil {
		skip = filepath.ToSlash(rel)
	}
	b := r.st.Batch()
	files, touched := watch.Compare(r.t.Project, skip, r.idx, func(raw []byte) { r.red.Learn(string(raw)) },
		func(p string, raw []byte) (string, error) { return b.Put(r.red.BytesNamed(p, raw)) })
	if err := b.Close(); err != nil {
		panic(err) // the event is kept for the next hook
	}
	r.found = r.found || touched || !r.had
	r.had = true
	return files
}

func (r *run) keep(p string, raw []byte) (string, error) { return r.st.Put(r.red.BytesNamed(p, raw)) }

func (r *run) manifest() (map[string]any, error) {
	// Only the names are somebody else's text; the hashes are omnilog's own.
	tree := watch.Tree{}
	for p, e := range r.idx.Tree() {
		e.Path = r.red.Text(p)
		tree[e.Path] = e
	}
	h, err := r.st.Put(tree.Encode())
	if err != nil {
		return nil, err
	}
	man := map[string]any{"$object": h, "files": len(tree)}
	if un := r.idx.Unread(); len(un) > 0 {
		for i := range un {
			un[i] = r.red.Text(un[i])
		}
		man["unread"] = un
	}
	return man, nil
}

func (r *run) sessionStart(late map[string]any) error {
	r.look()
	if r.alien {
		if err := r.relist(); err != nil {
			return err
		}
	}
	man, err := r.manifest()
	if err != nil {
		return err
	}
	rec := r.record("session.start")
	rec.Info = map[string]any{
		"project": r.red.Text(r.t.Project), "tree": man, "os": runtime.GOOS, "arch": runtime.GOARCH,
	}
	if r.e.Source != "" {
		rec.Info["source"] = r.e.Source
	}
	rec.Info["env"] = r.red.Value(setting())
	if d := watch.EmptyDirs(r.t.Project); len(d) > 0 {
		rec.Info["empty"] = r.red.Value(d)
	}
	if g := gitHead(r.t.Project); g != nil {
		rec.Info["git"] = r.red.Value(g)
	}
	for k, v := range late {
		rec.Info[k] = v
	}
	if err := r.append(rec); err != nil {
		return err
	}
	// Calls left open by a crash belong to sessions that are over.
	if r.e.Source == "startup" {
		keep := r.calls[:0]
		for _, c := range r.calls {
			if time.Since(time.UnixMilli(c.At)) < 24*time.Hour && c.Session != r.e.Session {
				keep = append(keep, c)
			}
		}
		r.calls = keep
		r.saveCalls()
	}
	return safe.Write(filepath.Join(r.t.Dir, "session-"+plain(r.e.Session)), nil)
}

func plain(s string) string {
	return strings.Map(func(c rune) rune {
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '-' {
			return c
		}
		return '_'
	}, s)
}

// begun makes sure that a session has its starting point, even when omnilog was switched
// on in the middle of it.
func (r *run) begun() error {
	if _, err := os.Stat(filepath.Join(r.t.Dir, "session-"+plain(r.e.Session))); err == nil {
		return nil
	}
	return r.sessionStart(map[string]any{"late": true})
}

func (r *run) saveCalls() {
	b, _ := json.Marshal(r.calls)
	f := filepath.Join(r.t.Dir, "open.json")
	if safe.Own(f, false) != nil {
		safe.Write(f, b) // replaces a link that somebody put there
		return
	}
	safe.Over(f, b)
}

// others lists calls, besides this one, that may be changing files right now.
func (r *run) others() (ids []string, behind bool) {
	for _, c := range r.calls {
		if c.Writes && c.Call != r.e.Call {
			ids = append(ids, c.Call)
			behind = behind || c.Behind
		}
	}
	return
}

// outsideChanges records what changed since the last look while no recorded call was
// making its change: a person's edit, or a command still running in the background.
func (r *run) outsideChanges() error {
	r.loadIndex()
	lost := !r.had || r.alien
	files := r.look()
	if lost {
		return r.relist()
	}
	if len(files) == 0 {
		return nil
	}
	rec := r.record("change")
	rec.Agent, rec.AgentType, rec.Model, rec.Cwd = "", "", "", ""
	rec.Files = files
	ids, _ := r.others()
	rec.Overlap = ids
	by := "outside"
	if len(ids) > 0 {
		by = "running calls"
	}
	rec.Info = map[string]any{"by": by}
	return r.append(rec)
}

// relist records all files anew after omnilog's own list of them was lost or changed. What
// happened to files in between can be seen only by comparing this list with the one before.
func (r *run) relist() error {
	man, err := r.manifest()
	if err != nil {
		return err
	}
	rec := r.record("log.files") // a project that omnilog has not seen at this place
	if r.alien {
		rec = r.record("log.break")
		rec.Broke = &ledger.Break{Why: "omnilog's list of the project's files was removed or changed by something else", Seq: r.w.Last.Seq}
	}
	r.alien = false
	rec.Info = map[string]any{"tree": man}
	return r.append(rec)
}

func (r *run) learnAll(vs ...any) {
	var texts []string
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case string:
			texts = append(texts, t)
		case []any:
			for _, x := range t {
				walk(x)
			}
		case map[string]any:
			for _, x := range t {
				walk(x)
			}
		}
	}
	for _, v := range vs {
		walk(v)
	}
	r.red.Learn(texts...)
	// Value sees object keys, which give their values context; its result is not needed yet.
	for _, v := range vs {
		r.red.Value(v)
	}
}

// slim moves long texts out of a record and into the store.
func (r *run) slim(v any) any {
	switch t := v.(type) {
	case string:
		if len(t) > inline {
			if h, err := r.st.Put([]byte(t)); err == nil {
				return map[string]any{"$object": h, "bytes": len(t)}
			}
		}
	case []any:
		for i := range t {
			t[i] = r.slim(t[i])
		}
	case map[string]any:
		for k := range t {
			t[k] = r.slim(t[k])
		}
	}
	return v
}

func (r *run) clean(v any) any {
	if m, ok := v.(map[string]any); ok && m == nil {
		return nil
	}
	return r.slim(plainKeys(r.red.Value(v)))
}

// plainKeys keeps input from passing itself off as a pointer into the store.
func plainKeys(v any) any {
	switch t := v.(type) {
	case []any:
		for i := range t {
			t[i] = plainKeys(t[i])
		}
	case map[string]any:
		for _, x := range t {
			plainKeys(x)
		}
		if x, ok := t["$object"]; ok {
			delete(t, "$object")
			t["$object (input)"] = x
		}
	}
	return v
}

func (r *run) pre() error {
	if err := r.begun(); err != nil {
		return err
	}
	r.learnAll(r.e.Input)
	alias := ""
	writes := !readOnly[r.e.Tool]
	call := openCall{Call: r.e.Call, Session: r.e.Session, Agent: r.e.AgentID, Writes: writes, At: time.Now().UnixMilli()}
	if writes {
		if err := r.outsideChanges(); err != nil {
			return err
		}
		p, rel := r.named()
		if rel != "" && filepath.Clean(p) != filepath.Join(r.t.Project, filepath.FromSlash(rel)) {
			alias = rel
		}
		if p != "" && rel == "" {
			f := &ledger.File{Path: filepath.ToSlash(p)}
			if e, ok := watch.One(p, p, r.keep); ok {
				f.Before, f.Unstored = e.Hash, e.Big
			} else {
				f.Unread = e.Unread
			}
			f.Path = "" // the true name may hold a secret; the call's end has it again
			call.Outside = f
		}
		call.Reflog = size(reflog(r.t.Project))
	}
	rec := r.record("call.start")
	rec.Call, rec.Tool = r.e.Call, r.e.Tool
	rec.Input = r.clean(map[string]any(r.e.Input))
	if alias != "" {
		// The call reaches the project by another name (a symbolic link): say which file it is.
		rec.Info = map[string]any{"file": r.red.Text(alias)}
	}
	rec.Overlap, _ = r.others()
	if writes {
		r.calls = append(r.calls, call)
		r.saveCalls()
	}
	return r.append(rec)
}

// started reports whether the log holds a call's start. It is almost always near the end.
func (r *run) started() bool {
	f, err := os.Open(r.t.Log)
	if err != nil {
		return false
	}
	defer f.Close()
	size, _ := f.Seek(0, io.SeekEnd)
	key := []byte(`"call":"` + r.e.Call + `"`)
	for n := int64(256 << 10); ; n *= 16 {
		n = min(n, size)
		b := make([]byte, n)
		f.ReadAt(b, size-n)
		if bytes.Contains(b, key) {
			return true
		}
		if n == size {
			return false
		}
	}
}

// named is the file a file tool names, and its path in the watched tree ("" outside it).
func (r *run) named() (string, string) {
	if !FileTools[r.e.Tool] {
		return "", ""
	}
	p, _ := r.e.Input["file_path"].(string)
	if p == "" {
		p, _ = r.e.Input["notebook_path"].(string)
	}
	if p == "" {
		return "", ""
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(r.e.Cwd, p)
	}
	rel, _ := watch.Rel(r.t.Project, p)
	return p, rel
}

func (r *run) post() error {
	if err := r.begun(); err != nil {
		return err
	}
	ok := r.e.Name == "PostToolUse"
	result := r.e.Response
	if m, is := result.(map[string]any); is && FileTools[r.e.Tool] {
		// The same contents again: `files` already names them, before and after.
		for _, k := range []string{"content", "originalFile", "structuredPatch", "gitDiff", "oldString", "newString", "edits", "original_file", "updated_file"} {
			delete(m, k)
		}
	}
	if !ok {
		result = map[string]any{"error": r.e.Error}
		if r.e.Interrupt {
			result.(map[string]any)["interrupted"] = true
		}
	}
	r.learnAll(r.e.Input, result)

	var call *openCall
	keep := r.calls[:0:0]
	for i, c := range r.calls {
		if c.Call == r.e.Call {
			call = &r.calls[i]
			if m, is := r.e.Response.(map[string]any); is && m["backgroundTaskId"] != nil {
				c.Behind = true
				keep = append(keep, c)
			}
			continue
		}
		keep = append(keep, c)
	}

	rec := r.record("call.end")
	rec.Call, rec.Tool, rec.OK = r.e.Call, r.e.Tool, &ok
	if call == nil && (!readOnly[r.e.Tool] || !r.started()) {
		// The start was never seen, so the end has to carry the input.
		rec.Input = r.clean(map[string]any(r.e.Input))
		rec.Info = map[string]any{"late": true}
	}
	if !readOnly[r.e.Tool] {
		r.loadIndex()
		lost := !r.had || r.alien
		rec.Files = r.look()
		if lost {
			rec.Files = nil
			if err := r.relist(); err != nil {
				return err
			}
		}
		if call != nil && call.Outside != nil {
			f := *call.Outside
			p, _ := r.named()
			f.Path = filepath.ToSlash(p)
			if e, there := watch.One(filepath.FromSlash(f.Path), f.Path, r.keep); there {
				f.After, f.Mode, f.Bytes, f.Unstored = e.Hash, e.Mode, e.Size, f.Unstored || e.Big
				f.Unread = false
			} else if e.Unread {
				f.Mode, f.Bytes, f.Unread = e.Mode, e.Size, true
			}
			if f.Before != f.After || f.Unread {
				rec.Files = append(rec.Files, f)
			}
		}
	}
	if call != nil && call.Writes {
		if c := commits(r.t.Project, call.Reflog); len(c) > 0 {
			rec.Info = map[string]any{"commits": c}
		}
	}
	// After the session's first command, because Claude Code writes its set-up of the shell
	// just before that one runs.
	if mark := filepath.Join(r.t.Dir, "shell-"+plain(r.e.Session)); r.e.Tool == "Bash" {
		if _, err := os.Stat(mark); err != nil {
			if b := snapshot(); len(b) > 0 {
				if h, err := r.st.Put(r.red.Bytes(b)); err == nil {
					if rec.Info == nil {
						rec.Info = map[string]any{}
					}
					rec.Info["shell"] = map[string]any{"$object": h, "bytes": len(b)}
				}
			}
			safe.Write(mark, nil)
		}
	}
	rec.Result = r.clean(result)
	rec.MS, _ = r.e.MS.Int64()
	rec.Overlap, _ = r.others()
	if r.calls = keep; call != nil {
		r.saveCalls()
	}
	return r.append(rec)
}

func (r *run) stop() error {
	if err := r.begun(); err != nil {
		return err
	}
	if err := r.outsideChanges(); err != nil {
		return err
	}
	rec := r.record("response")
	rec.Cwd = ""
	ok := r.e.Name == "Stop"
	rec.OK = &ok
	t := readTurn(r.e.Transcript, false)
	rec.Info = r.counted(t)
	if t.cost > 0 {
		rec.Info["output_tokens"] = t.cost
	}
	if err := r.append(rec); err != nil {
		return err
	}
	return r.fingerprint()
}

func (r *run) counted(t turn) map[string]any {
	info := map[string]any{"calls": len(t.calls)}
	if miss := missing(r.t.Log, t.calls); len(miss) > 0 {
		// Claude Code's transcript has calls that no hook reported.
		info["unrecorded"] = miss
	}
	return info
}

func (r *run) agentEnd() error {
	rec := r.record("agent.end")
	if r.e.AgentTr != "" {
		rec.Info = r.counted(readTurn(r.e.AgentTr, true))
	}
	return r.append(rec)
}

func (r *run) sessionEnd() error {
	if err := r.begun(); err != nil {
		return err
	}
	if err := r.outsideChanges(); err != nil {
		return err
	}
	man, err := r.manifest()
	if err != nil {
		return err
	}
	rec := r.record("session.end")
	rec.Cwd = ""
	rec.Info = map[string]any{"tree": man, "reason": r.e.Reason}
	if err := r.append(rec); err != nil {
		return err
	}
	keep := r.calls[:0]
	for _, c := range r.calls {
		if c.Session != r.e.Session {
			keep = append(keep, c)
		}
	}
	r.calls = keep
	r.saveCalls()
	return r.fingerprint()
}

func (r *run) fingerprint() error {
	if r.t.Anchor == "" {
		return nil
	}
	p := r.w.Last
	p.At = machine.Place(r.t.Log)
	return anchor.Later(r.t.Project, r.t.Dir, r.t.Anchor, p)
}

// missing returns the ids that the log does not hold.
func missing(log string, ids []string) []string {
	if len(ids) == 0 {
		return nil
	}
	b, err := os.ReadFile(log)
	if err != nil {
		return nil
	}
	var out []string
	for _, id := range ids {
		if !bytes.Contains(b, []byte(`"call":"`+id+`"`)) {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}
