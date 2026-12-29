package ledger

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type maker struct {
	path string
	key  ed25519.PrivateKey
	pub  string
	head *Point
}

func newMaker(t testing.TB) *maker {
	p, k, _ := ed25519.GenerateKey(rand.Reader)
	return &maker{path: filepath.Join(t.TempDir(), "log.jsonl"), key: k, pub: base64.RawURLEncoding.EncodeToString(p)}
}

// write appends n records as n separate hooks would.
func (m *maker) write(t testing.TB, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		w := &Writer{Path: m.path, Key: m.key, Pub: m.pub, App: "test", Head: m.head}
		if err := w.Begin(); err != nil {
			t.Fatal(err)
		}
		if err := w.Append(&Record{Event: "call.end", Tool: "Bash", Input: map[string]any{"command": fmt.Sprintf("echo %d caf\u00e9 \U0001f600", w.Last.Seq)}}); err != nil {
			t.Fatal(err)
		}
		w.Close()
		h := w.Last
		m.head = &h
	}
}

func (m *maker) read(t testing.TB) []byte {
	b, err := os.ReadFile(m.path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (m *maker) checks() Checks { return Checks{Pub: m.pub, Head: m.head} }

func TestIntact(t *testing.T) {
	m := newMaker(t)
	m.write(t, 12)
	b := m.read(t)
	if r := Verify(b, m.checks()); !r.OK() || r.Records != 13 {
		t.Fatalf("%d records, %v", r.Records, r.Problems)
	}
	for i, c := range b {
		if c != '\n' && (c < 0x20 || c > 0x7e) {
			t.Fatalf("byte %d is not printable ASCII: %q", i, c)
		}
	}
	r, _ := Parse(bytes.Split(b, []byte("\n"))[1])
	if got := r.Input.(map[string]any)["command"]; got != "echo 0 caf\u00e9 \U0001f600" {
		t.Fatalf("text was not kept: %q", got)
	}
}

// Every single-byte change, everywhere in the log.
func TestEveryByteCounts(t *testing.T) {
	m := newMaker(t)
	m.write(t, 3)
	b := m.read(t)
	for i := range b {
		for _, x := range []byte{b[i] ^ 1, b[i] ^ 0x20, ' ', '\n'} {
			if x == b[i] {
				continue
			}
			c := append([]byte(nil), b...)
			c[i] = x
			if Verify(c, m.checks()).OK() {
				t.Fatalf("byte %d %q -> %q passed", i, b[i], x)
			}
		}
	}
}

func TestLinesRemovedMovedRepeated(t *testing.T) {
	m := newMaker(t)
	m.write(t, 9)
	lines := bytes.SplitAfter(m.read(t), []byte("\n"))
	lines = lines[:len(lines)-1]
	n := len(lines)
	try := func(name string, ls [][]byte) {
		t.Helper()
		if Verify(bytes.Join(ls, nil), m.checks()).OK() {
			t.Errorf("%s passed", name)
		}
	}
	for i := 0; i < n; i++ {
		for j := i + 1; j <= n; j++ {
			try(fmt.Sprintf("removing %d..%d", i, j), append(append([][]byte{}, lines[:i]...), lines[j:]...))
		}
		for j := i + 1; j < n; j++ {
			ls := append([][]byte{}, lines...)
			ls[i], ls[j] = ls[j], ls[i]
			try(fmt.Sprintf("swapping %d and %d", i, j), ls)
		}
		try(fmt.Sprintf("repeating %d", i), append(append(append([][]byte{}, lines[:i+1]...), lines[i]), lines[i+1:]...))
	}
	try("everything", nil)
}

// forge rebuilds the log from its records after change, the way an attacker with the
// source of omnilog would, signing with the key given.
func forge(b []byte, key ed25519.PrivateKey, pub string, change func(*Record) bool) []byte {
	var out []byte
	prev, seq := Zero, int64(0)
	for _, l := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
		r, _ := Parse(l)
		if r.Event == "log.open" {
			r.Info["pub"] = pub
		}
		if !change(r) {
			continue
		}
		r.Prev, r.Seq = prev, seq
		line, _ := Encode(r, key)
		prev, seq = r.Hash, seq+1
		out = append(append(out, line...), '\n')
	}
	return out
}

func TestForgery(t *testing.T) {
	m := newMaker(t)
	m.write(t, 6)
	b := m.read(t)
	edit := func(r *Record) bool {
		if in, ok := r.Input.(map[string]any); ok && r.Seq == 3 {
			in["command"] = "echo nothing to see"
		}
		return true
	}
	op, ok, _ := ed25519.GenerateKey(rand.Reader)
	other := base64.RawURLEncoding.EncodeToString(op)
	if Verify(forge(b, ok, other, edit), m.checks()).OK() {
		t.Error("a rewrite signed with another key passed")
	}
	if Verify(forge(b, ok, m.pub, edit), m.checks()).OK() {
		t.Error("a rewrite that names the right key but is signed by another passed")
	}
	if Verify(forge(b, nil, "", edit), m.checks()).OK() {
		t.Error("an unsigned rewrite passed")
	}
	// With this machine's own key only the notes kept elsewhere can tell.
	mine := forge(b, m.key, m.pub, edit)
	if Verify(mine, m.checks()).OK() {
		t.Error("a rewrite with the machine's key got past the machine's own note")
	}
	anchor := Point{Log: m.head.Log, Seq: m.head.Seq, Hash: m.head.Hash}
	r := Verify(mine, Checks{Points: []Point{anchor}})
	if r.OK() {
		t.Error("a rewrite with the machine's key got past an outside fingerprint")
	}
	if r := Verify(b, Checks{Points: []Point{anchor}}); !r.OK() || r.Anchored != anchor.Seq {
		t.Errorf("the true log was not confirmed: %v", r.Problems)
	}
}

// Damage stays visible after omnilog has gone on writing.
func TestBreakIsRemembered(t *testing.T) {
	for name, damage := range map[string]func(string, []byte){
		"tail removed": func(p string, b []byte) {
			ls := bytes.SplitAfter(b, []byte("\n"))
			os.WriteFile(p, bytes.Join(ls[:4], nil), 0o600)
		},
		"log deleted": func(p string, _ []byte) { os.Remove(p) },
		"log emptied": func(p string, _ []byte) { os.WriteFile(p, nil, 0o600) },
	} {
		m := newMaker(t)
		m.write(t, 8)
		damage(m.path, m.read(t))
		m.write(t, 3)
		r := Verify(m.read(t), m.checks())
		if r.OK() {
			t.Errorf("%s: passed after three more records", name)
		}
		if !strings.Contains(fmt.Sprint(r.Problems), "omnilog noticed") {
			t.Errorf("%s: %v", name, r.Problems)
		}
	}
}

// A power cut in the middle of a write is not tampering, and must not look like it.
func TestInterruptedWrite(t *testing.T) {
	m := newMaker(t)
	m.write(t, 4)
	f, _ := os.OpenFile(m.path, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"v":2,"seq":5,"ts":"2026`)
	f.Close()
	m.write(t, 2)
	b := m.read(t)
	r := Verify(b, m.checks())
	if !r.OK() || len(r.Notes) != 1 {
		t.Fatalf("problems %v, notes %v", r.Problems, r.Notes)
	}
	if Verify(bytes.Replace(b, []byte("2026\n"), []byte("2027\n"), 1), m.checks()).OK() {
		t.Error("a changed fragment passed")
	}
	if Verify(bytes.Replace(b, []byte(`{"v":2,"seq":5,"ts":"2026`+"\n"), nil, 1), m.checks()).OK() {
		t.Error("a removed fragment passed")
	}
}

func FuzzVerify(f *testing.F) {
	m := newMaker(f)
	m.write(f, 3)
	good := m.read(f)
	f.Add(good)
	f.Fuzz(func(t *testing.T, b []byte) {
		if Verify(b, m.checks()).OK() && !bytes.Equal(b, good) {
			t.Fatalf("passed: %q", b)
		}
	})
}
