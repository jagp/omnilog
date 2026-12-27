// Package machine is what omnilog keeps on this computer outside every project: the
// signing key, where each log last ended, and keyed fingerprints of secrets seen before.
// It never holds a secret itself.
package machine

import (
	"bufio"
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

// Place names where a log stands on this machine, without giving the path away.
func Place(log string) string {
	if abs, err := filepath.Abs(log); err == nil {
		log = abs
	}
	if real, err := filepath.EvalSymlinks(filepath.Dir(log)); err == nil {
		log = filepath.Join(real, filepath.Base(log))
	}
	s := sha256.Sum256([]byte(log))
	return hex.EncodeToString(s[:8])
}

func (m *Machine) headFile(log string) string { return filepath.Join(m.Dir, "heads", Place(log)) }

// Head is where this machine last left the log at that path, or nil.
func (m *Machine) Head(log string) *ledger.Point {
	if m.Dir == "" {
		return nil
	}
	b, err := os.ReadFile(m.headFile(log))
	if err != nil {
		return nil
	}
	p := &ledger.Point{}
	if json.Unmarshal(b, p) != nil || p.Hash == "" {
		return nil
	}
	return p
}

func (m *Machine) SetHead(log string, p ledger.Point) {
	if m.Dir == "" {
		return
	}
	f := m.headFile(log)
	b, _ := json.Marshal(p)
	if os.WriteFile(f, b, 0o600) != nil {
		os.MkdirAll(filepath.Dir(f), 0o700)
		os.WriteFile(f, b, 0o600)
	}
}

// Seen returns the fingerprints of secrets found by earlier actions (id -> kind).
func (m *Machine) Seen() map[string]string {
	out := map[string]string{}
	if m.Dir == "" {
		return out
	}
	f, err := os.Open(filepath.Join(m.Dir, "seen"))
	if err != nil {
		return out
	}
	defer f.Close()
	for sc := bufio.NewScanner(f); sc.Scan(); {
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
