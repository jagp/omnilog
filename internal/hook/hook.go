// Package hook turns one Claude Code hook event into records in the log.
package hook

import (
	"bytes"
	"encoding/json"
	"errors"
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
	"github.com/jagp/omnilog/internal/scope"
	"github.com/jagp/omnilog/internal/store"
	"github.com/jagp/omnilog/internal/watch"
)

type event struct {
	Session    string         `json:"session_id"`
	Transcript string         `json:"transcript_path"`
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
}

// Handle records one event. It returns an error only for omnilog's own error file: the
// caller always exits 0.
func Handle(raw []byte, app string) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	r := &run{}
	if err := d.Decode(&r.e); err != nil {
		return err
	}
	if r.e.Name == "" || (strings.HasPrefix(r.e.Name, "Stop") && r.e.StopActive) {
		return nil
	}
	var ok bool
	if r.t, ok = scope.Resolve(r.e.Cwd); !ok {
		return nil
	}
	if r.t.Off {
		if _, err := os.Stat(r.t.Log); err != nil {
			return nil // never logged here: leave no trace
		}
	} else if err := prepare(r.t.Dir, r.t.Log); err != nil {
		return err
	}
	done := lock.Take(filepath.Join(r.t.Dir, "lock"), 20*time.Second)
	if done == nil {
		return errors.New("the log stayed locked by another hook")
	}
	defer done()

	r.m = machine.Open()
	r.w = &ledger.Writer{Path: r.t.Log, Key: r.m.Sign, Pub: r.m.Pub(), App: app, Head: r.m.Head(r.t.Log)}
	if err := r.w.Begin(); err != nil {
		return err
	}
	defer func() { r.w.Close(); r.m.SetHead(r.t.Log, r.w.Last) }()

	if gone, err := r.offSwitch(); gone || err != nil {
		return err
	}
	r.st = store.Store{Dir: filepath.Join(r.t.Dir, "objects")}
	r.seen = r.m.Seen()
	r.red = redact.New(redact.Options{Key: r.m.Mask, Known: known(r.t.Project), Hashes: r.seen})
	defer func() { r.m.Remember(r.seen, r.red.Found()) }()
	if b, err := os.ReadFile(filepath.Join(r.t.Dir, "open.json")); err == nil {
		json.Unmarshal(b, &r.calls)
	}
	return r.dispatch()
}

// prepare makes the log's folder. A folder of omnilog's own hides itself from git.
func prepare(dir, log string) error {
	if _, err := os.Stat(dir); err == nil {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(log), 0o700); err != nil {
		return err
	}
	if n := filepath.Base(dir); n == ".omnilog" || strings.HasSuffix(n, ".d") {
		return os.WriteFile(filepath.Join(dir, ".gitignore"), []byte("*\n"), 0o600)
	}
	return nil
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
			err = os.WriteFile(mark, nil, 0o600)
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
	return r.w.Append(rec)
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
		return r.append(r.record("agent.end"))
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
	b, err := os.ReadFile(r.indexFile())
	r.had = err == nil
	r.idx = watch.Load(b)
}

func (r *run) saveIndex() {
	f := r.indexFile()
	if os.WriteFile(f+".new", r.idx.Bytes(), 0o600) == nil {
		os.Rename(f+".new", f)
	}
}

func (r *run) keep(_ string, raw []byte) (string, error) { return r.st.Put(r.red.Bytes(raw)) }

// look compares the tree with the index and returns what changed.
func (r *run) look() []ledger.File {
	r.loadIndex()
	skip := ""
	if rel, err := filepath.Rel(r.t.Project, r.t.Dir); err == nil {
		skip = filepath.ToSlash(rel)
	}
	files, touched := watch.Compare(r.t.Project, skip, r.idx, func(raw []byte) { r.red.Learn(string(raw)) }, r.keep)
	if touched || !r.had {
		r.saveIndex()
		r.had = true
	}
	return files
}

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
	return map[string]any{"$object": h, "files": len(tree)}, nil
}

func (r *run) sessionStart(late map[string]any) error {
	r.look()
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
	return os.WriteFile(filepath.Join(r.t.Dir, "session-"+safe(r.e.Session)), nil, 0o600)
}

func safe(s string) string {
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
	if _, err := os.Stat(filepath.Join(r.t.Dir, "session-"+safe(r.e.Session))); err == nil {
		return nil
	}
	return r.sessionStart(map[string]any{"late": true})
}

func (r *run) saveCalls() {
	b, _ := json.Marshal(r.calls)
	os.WriteFile(filepath.Join(r.t.Dir, "open.json"), b, 0o600)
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
	lost := !r.had
	files := r.look()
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
	if lost {
		by = "unknown: omnilog's own list of files was missing, so every file counts as new"
	}
	rec.Info = map[string]any{"by": by}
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
	return r.slim(r.red.Value(v))
}

func (r *run) pre() error {
	if err := r.begun(); err != nil {
		return err
	}
	r.learnAll(r.e.Input)
	writes := !readOnly[r.e.Tool]
	call := openCall{Call: r.e.Call, Session: r.e.Session, Agent: r.e.AgentID, Writes: writes, At: time.Now().UnixMilli()}
	if writes {
		if err := r.outsideChanges(); err != nil {
			return err
		}
		if p, watched := r.named(); p != "" && !watched {
			f := &ledger.File{Path: filepath.ToSlash(p)}
			if e, ok := watch.One(p, p, r.keep); ok {
				f.Before, f.Unstored = e.Hash, e.Big
			}
			call.Outside = f
		}
	}
	rec := r.record("call.start")
	rec.Call, rec.Tool = r.e.Call, r.e.Tool
	rec.Input = r.clean(map[string]any(r.e.Input))
	rec.Overlap, _ = r.others()
	r.calls = append(r.calls, call)
	r.saveCalls()
	return r.append(rec)
}

// named is the file a file tool names, and whether the watched tree holds it.
func (r *run) named() (string, bool) {
	if !FileTools[r.e.Tool] {
		return "", false
	}
	p, _ := r.e.Input["file_path"].(string)
	if p == "" {
		p, _ = r.e.Input["notebook_path"].(string)
	}
	if p == "" {
		return "", false
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(r.e.Cwd, p)
	}
	return p, watch.Watched(r.t.Project, p)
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
	if call == nil {
		// The start was never seen, so the end has to carry the input.
		rec.Input = r.clean(map[string]any(r.e.Input))
		rec.Info = map[string]any{"late": true}
	}
	if !readOnly[r.e.Tool] {
		rec.Files = r.look()
		if call != nil && call.Outside != nil {
			f := *call.Outside
			if e, there := watch.One(filepath.FromSlash(f.Path), f.Path, r.keep); there {
				f.After, f.Mode, f.Bytes, f.Unstored = e.Hash, e.Mode, e.Size, f.Unstored || e.Big
			}
			if f.Before != f.After {
				rec.Files = append(rec.Files, f)
			}
		}
	}
	rec.Result = r.clean(result)
	rec.MS, _ = r.e.MS.Int64()
	rec.Overlap, _ = r.others()
	r.calls = keep
	r.saveCalls()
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
	t := readTurn(r.e.Transcript)
	rec.Info = map[string]any{"calls": len(t.calls)}
	if t.cost > 0 {
		rec.Info["output_tokens"] = t.cost
	}
	if miss := missing(r.t.Log, t.calls); len(miss) > 0 {
		// Claude Code's transcript has calls that no hook reported.
		rec.Info["unrecorded"] = miss
	}
	if err := r.append(rec); err != nil {
		return err
	}
	return r.fingerprint()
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
