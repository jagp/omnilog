// Package machine is what omnilog keeps on this computer outside every project: the
// signing key, where each log last ended, and keyed fingerprints of secrets seen before.
// It never holds a secret itself.
package machine

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/jagp/omnilog/internal/ledger"
	"github.com/jagp/omnilog/internal/safe"
)

type Machine struct {
	Dir  string
	Sign ed25519.PrivateKey // nil when there is no place to keep a key
	Mask []byte             // key for secret fingerprints
}

// ConfigDir is Claude Code's own per-user folder.
func ConfigDir() string {
	if d := strings.TrimSpace(os.Getenv("CLAUDE_CONFIG_DIR")); d != "" {
		return d
	}
	h, err := os.UserHomeDir()
	if err != nil || h == "" {
		return ""
	}
	return filepath.Join(h, ".claude")
}

// Open loads this machine's key, making one the first time.
func Open() *Machine {
	base := ConfigDir()
	if base == "" {
		return ephemeral()
	}
	m := &Machine{Dir: filepath.Join(base, "omnilog")}
	p := filepath.Join(m.Dir, "key")
	seed := readSeed(p)
	if seed == nil {
		os.MkdirAll(m.Dir, 0o700)
		fresh := make([]byte, 32)
		rand.Read(fresh)
		// Written beside and linked into place, so two first hooks agree on one key.
		tmp := p + "-" + hex.EncodeToString(fresh[:4])
		if os.WriteFile(tmp, []byte(hex.EncodeToString(fresh)+"\n"), 0o600) == nil {
			if os.Link(tmp, p) != nil {
				if f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err == nil {
					f.WriteString(hex.EncodeToString(fresh) + "\n")
					f.Close()
				}
			}
			os.Remove(tmp)
		}
		if seed = readSeed(p); seed == nil {
			return ephemeral()
		}
	}
	m.keys(seed)
	return m
}

// Peek is Open for readers: it makes nothing.
func Peek() *Machine {
	base := ConfigDir()
	if base == "" {
		return &Machine{}
	}
	m := &Machine{Dir: filepath.Join(base, "omnilog")}
	if s := readSeed(filepath.Join(m.Dir, "key")); s != nil {
		m.keys(s)
	}
	return m
}

func readSeed(p string) []byte {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	s, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(s) != 32 {
		return nil
	}
	return s
}

func (m *Machine) keys(seed []byte) {
	a := sha256.Sum256(append([]byte("omnilog sign "), seed...))
	b := sha256.Sum256(append([]byte("omnilog mask "), seed...))
	m.Sign, m.Mask = ed25519.NewKeyFromSeed(a[:]), b[:]
}

// ephemeral still hides secrets, but cannot sign: a key nobody keeps proves nothing.
func ephemeral() *Machine {
	b := make([]byte, 32)
	rand.Read(b)
	return &Machine{Mask: b}
}

func (m *Machine) Pub() string {
	if m.Sign == nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(m.Sign.Public().(ed25519.PublicKey))
}

// Place names where a log stands: this computer and this path, as a digest.
func Place(log string) string {
	if abs, err := filepath.Abs(log); err == nil {
		log = abs
	}
	if real, err := filepath.EvalSymlinks(filepath.Dir(log)); err == nil {
		log = filepath.Join(real, filepath.Base(log))
	}
	host, _ := os.Hostname()
	s := sha256.Sum256([]byte(host + "\x00" + log))
	return hex.EncodeToString(s[:8])
}

// A Note is what this machine knows about the log at one place: where it ended, and what
// omnilog's own lists of files looked like (the one before the last write and the one
// after: a crash leaves either).
type Note struct {
	ledger.Point
	Path  string               `json:"path"`
	Lists map[string][2]string `json:"lists,omitempty"`
}

func (m *Machine) file(kind, name string) string {
	return filepath.Join(m.Dir, "heads", kind+name)
}

// Note reads the note for the log with this name, or nil. Notes go by a log's name, not by
// its place, so that folders can be moved and swapped.
func (m *Machine) Note(name string) *Note {
	if m.Dir == "" || !ledger.Name(name) {
		return nil
	}
	b, err := safe.Read(m.file("log-", name), 8<<20)
	if err != nil {
		return nil
	}
	n := &Note{}
	if json.Unmarshal(b, n) != nil || n.Hash == "" || n.Log != name {
		return nil
	}
	return n
}

func (m *Machine) SetNote(log string, n Note) {
	if m.Dir == "" || !ledger.Name(n.Log) {
		return
	}
	n.Path = log
	b, _ := json.Marshal(n)
	f := m.file("log-", n.Log)
	if safe.Over(f, b) != nil {
		os.MkdirAll(filepath.Dir(f), 0o700)
		safe.Write(f, b)
	}
}

// Name notes which log stands at a place.
func (m *Machine) Name(name, log string) {
	if m.Dir != "" {
		os.MkdirAll(filepath.Join(m.Dir, "heads"), 0o700)
		safe.Write(m.file("", Place(log)), []byte(name))
	}
}

// Head is the log that this machine left at that place, and where it ended, or nil.
func (m *Machine) Head(log string) *ledger.Point {
	if m.Dir == "" {
		return nil
	}
	b, err := safe.Read(m.file("", Place(log)), 1<<10)
	if err != nil {
		return nil
	}
	if n := m.Note(strings.TrimSpace(string(b))); n != nil {
		return &n.Point
	}
	return nil
}

// Find is where this machine left the log with this name. path is "" when that was at log.
func (m *Machine) Find(name, log string) (p *ledger.Point, path string) {
	n := m.Note(name)
	if n == nil {
		return nil, ""
	}
	if Place(n.Path) == Place(log) {
		return &n.Point, ""
	}
	return &n.Point, n.Path
}

// Elsewhere reports whether a log goes on at another place than log.
func (m *Machine) Elsewhere(name, log string) bool {
	p, path := m.Find(name, log)
	return p != nil && path != "" && ledger.FirstName(path) == name
}

// Swap remembers which log a project writes to and returns the one before it, if another.
func (m *Machine) Swap(project, log string) string {
	if m.Dir == "" {
		return ""
	}
	f := m.file("target-", Place(project))
	b, err := safe.Read(f, 1<<16)
	if err == nil && string(b) == log {
		return ""
	}
	if safe.Write(f, []byte(log)) != nil {
		os.MkdirAll(filepath.Dir(f), 0o700)
		safe.Write(f, []byte(log))
	}
	return string(b)
}

// Late is where events wait that could not be written to a log when they happened.
func (m *Machine) Late(log string) string {
	if m.Dir == "" {
		return ""
	}
	return m.file("late-", Place(log))
}

// Seen returns the fingerprints of secrets found by earlier actions (id -> kind).
func (m *Machine) Seen() map[string]string {
	out := map[string]string{}
	if m.Dir == "" {
		return out
	}
	b, err := safe.Read(filepath.Join(m.Dir, "seen"), 64<<20)
	if err != nil {
		return out
	}
	for sc := bufio.NewScanner(bytes.NewReader(b)); sc.Scan(); {
		if id, kind, ok := strings.Cut(sc.Text(), " "); ok {
			out[id] = kind
		}
	}
	return out
}

// Remember adds fingerprints that are not in old yet.
func (m *Machine) Remember(old, found map[string]string) {
	var add []string
	for id, kind := range found {
		if _, ok := old[id]; !ok {
			add = append(add, id+" "+kind+"\n")
		}
	}
	if len(add) == 0 || m.Dir == "" {
		return
	}
	sort.Strings(add)
	f, err := os.OpenFile(filepath.Join(m.Dir, "seen"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	f.WriteString(strings.Join(add, ""))
	f.Close()
}
