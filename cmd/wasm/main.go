//go:build js && wasm

// The try-it page's engine: the same redaction, ledger and checks as the real program,
// compiled for the browser. Nothing leaves the page.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"syscall/js"
	"time"

	"github.com/jagp/omnilog/internal/ledger"
	"github.com/jagp/omnilog/internal/redact"
	"github.com/jagp/omnilog/internal/view"
)

var (
	key  ed25519.PrivateKey
	pub  string
	mask = make([]byte, 32)
	seen = map[string]string{}
	last ledger.Point
)

func add(r *ledger.Record) string {
	r.V, r.Seq, r.Prev = ledger.Version, last.Seq+1, last.Hash
	if r.TS == "" {
		r.TS = time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	}
	line, err := ledger.Encode(r, key)
	if err != nil {
		return ""
	}
	last.Seq, last.Hash, last.TS = r.Seq, r.Hash, r.TS
	return string(line)
}

func open() string {
	p, k, _ := ed25519.GenerateKey(rand.Reader)
	key, pub = k, base64.RawURLEncoding.EncodeToString(p)
	rand.Read(mask)
	seen = map[string]string{}
	last = ledger.Point{Log: "try-it-page", Seq: -1, Hash: ledger.Zero, Pub: pub}
	return add(&ledger.Record{Event: "log.open", Info: map[string]any{"log": last.Log, "pub": pub, "app": "omnilog (browser)"}})
}

func out(v any) string { b, _ := json.Marshal(v); return string(b) }

// act records one action {tool, agent, input, result, ok} and returns its two lines.
func act(raw string) string {
	var a struct {
		Tool, Agent string
		Input       map[string]any
		Result      any
		OK          *bool
	}
	if err := json.Unmarshal([]byte(raw), &a); err != nil {
		return out(map[string]any{"error": err.Error()})
	}
	r := redact.New(redact.Options{Key: mask, Hashes: seen})
	r.Learn(texts(a.Input)...)
	r.Learn(texts(a.Result)...)
	r.Value(a.Input)
	r.Value(a.Result)
	call := "call_" + strings.Repeat("0", 3) + js.Global().Get("String").Invoke(last.Seq+1).String()
	in := r.Value(map[string]any(a.Input))
	start := &ledger.Record{Event: "call.start", Session: "try", Agent: a.Agent, Tool: a.Tool, Call: call, Input: in, Secrets: r.Hits()}
	lines := []string{add(start)}
	if a.Result != nil {
		end := &ledger.Record{Event: "call.end", Session: "try", Agent: a.Agent, Tool: a.Tool, Call: call, OK: a.OK, Result: r.Value(a.Result)}
		lines = append(lines, add(end))
	}
	for id, kind := range r.Found() {
		seen[id] = kind
	}
	return out(map[string]any{"lines": lines, "hits": r.Hits(), "shown": view.What(start)})
}

func texts(v any) (o []string) {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		for _, x := range t {
			o = append(o, texts(x)...)
		}
	case map[string]any:
		for _, x := range t {
			o = append(o, texts(x)...)
		}
	}
	return
}

// check verifies a log's text; the second argument is a JSON fingerprint or "".
func check(text, point string) string {
	c := ledger.Checks{Pub: pub}
	var p ledger.Point
	if json.Unmarshal([]byte(point), &p) == nil && p.Hash != "" {
		p.Where = "the outside fingerprint"
		c.Points = []ledger.Point{p}
	}
	return out(ledger.Verify([]byte(text), c))
}

// forge does what an attacker with this machine's key would: it changes a command and
// signs every record anew, so that the log is perfect in itself.
func forge(text string) string {
	var b strings.Builder
	prev := ledger.Zero
	for i, l := range strings.Split(strings.TrimSpace(text), "\n") {
		r, ok := ledger.Parse([]byte(l))
		if !ok {
			continue
		}
		if in, is := r.Input.(map[string]any); is && r.Event == "call.start" {
			for k := range in {
				if k != "description" {
					in[k] = "echo nothing to see here"
				}
			}
		}
		r.Seq, r.Prev = int64(i), prev
		line, _ := ledger.Encode(r, key)
		prev = r.Hash
		b.Write(line)
		b.WriteByte('\n')
	}
	return b.String()
}

func main() {
	str := func(f func([]js.Value) string) js.Func {
		return js.FuncOf(func(_ js.Value, a []js.Value) any { return f(a) })
	}
	js.Global().Set("omnilog", map[string]any{
		"open":  str(func([]js.Value) string { return open() }),
		"act":   str(func(a []js.Value) string { return act(a[0].String()) }),
		"check": str(func(a []js.Value) string { return check(a[0].String(), a[1].String()) }),
		"forge": str(func(a []js.Value) string { return forge(a[0].String()) }),
		"end":   str(func([]js.Value) string { return out(last) }),
		"rules": str(func([]js.Value) string { return out(redact.Rules()) }),
	})
	js.Global().Call("dispatchEvent", js.Global().Get("Event").New("omnilog"))
	select {}
}
