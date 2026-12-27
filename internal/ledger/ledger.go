// Package ledger is the format of the log: one signed, chained JSON record per line.
//
// A line is   {...body...,"prev":"<64 hex>","hash":"<64 hex>","sig":"<86 base64url>"}
// where hash = sha256 of every byte before `,"hash":` and sig is an Ed25519 signature of
// "omnilog2:" + hash. The hash covers the bytes as written, so there is no canonical form
// to argue about: any changed byte is a changed hash, and because each body holds the hash
// of the line before it, a removed, added or moved line breaks the chain.
package ledger

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/jagp/omnilog/internal/redact"
)

const Version = 2

// Zero is the `prev` of the first record.
var Zero = strings.Repeat("0", 64)

// File is one file an action changed. An empty Before means it did not exist; an empty
// After means it is gone. Hashes name objects in the store (contents with secrets removed).
type File struct {
	Path   string `json:"path"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
	Mode   string `json:"mode,omitempty"`
	Bytes  int64  `json:"bytes,omitempty"`
	// Unstored: too large to keep, only fingerprinted.
	Unstored bool `json:"unstored,omitempty"`
	// Unread: the file changed, but could not be opened to see how.
	Unread bool `json:"unread,omitempty"`
}

// Break says that the log did not end where this machine last left it.
type Break struct {
	Why  string `json:"why"`
	Log  string `json:"log,omitempty"`
	Seq  int64  `json:"seq"`
	Hash string `json:"hash,omitempty"`
}

type Record struct {
	V         int            `json:"v"`
	Seq       int64          `json:"seq"`
	TS        string         `json:"ts"`
	Event     string         `json:"event"`
	Session   string         `json:"session,omitempty"`
	Agent     string         `json:"agent,omitempty"`
	AgentType string         `json:"agent_type,omitempty"`
	Model     string         `json:"model,omitempty"`
	Call      string         `json:"call,omitempty"`
	Tool      string         `json:"tool,omitempty"`
	Cwd       string         `json:"cwd,omitempty"`
	Input     any            `json:"input,omitempty"`
	OK        *bool          `json:"ok,omitempty"`
	Result    any            `json:"result,omitempty"`
	MS        int64          `json:"ms,omitempty"`
	Files     []File         `json:"files,omitempty"`
	Overlap   []string       `json:"overlap,omitempty"`
	Info      map[string]any `json:"info,omitempty"`
	Secrets   []redact.Hit   `json:"secrets,omitempty"`
	Broke     *Break         `json:"broke,omitempty"`
	Torn      string         `json:"torn,omitempty"`
	Prev      string         `json:"prev"`

	Hash string `json:"-"`
	Sig  string `json:"-"`
}

const (
	hashKey = `,"hash":"`
	sigKey  = `","sig":"`
	sigLen  = 86
	tailLen = len(hashKey) + 64 + len(sigKey) + sigLen + 2 // `"}`
	noSig   = "--------------------------------------------------------------------------------------"
)

// ASCII rewrites JSON so that it holds printable ASCII only, losing nothing.
func ASCII(b []byte) []byte {
	i := 0
	for i < len(b) && b[i] < 0x7f {
		i++
	}
	if i == len(b) {
		return b
	}
	out := append(make([]byte, 0, len(b)+len(b)/4), b[:i]...)
	for i < len(b) {
		if b[i] < 0x7f {
			out = append(out, b[i])
			i++
			continue
		}
		r, n := utf8.DecodeRune(b[i:])
		i += n
		if r > 0xffff {
			r -= 0x10000
			out = append(out, fmt.Sprintf(`\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&0x3ff))...)
		} else {
			out = append(out, fmt.Sprintf(`\u%04x`, r)...)
		}
	}
	return out
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// halfRecord is how every record that was cut off while being written begins.
var halfRecord = []byte(`{"v":2,"seq":`)

// Half reports whether bytes that are not records can be what crashes left behind.
func Half(b []byte) bool {
	for _, l := range bytes.Split(b, []byte("\n")) {
		if !bytes.HasPrefix(l, halfRecord) && !bytes.HasPrefix(halfRecord, l) {
			return false
		}
	}
	return true
}

func signed(hash string) []byte { return []byte("omnilog2:" + hash) }

// Encode turns a record into its line (without the newline) and fills in Hash and Sig.
// A nil key writes an unsigned record.
func Encode(r *Record, key ed25519.PrivateKey) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		return nil, err
	}
	body := ASCII(bytes.TrimRight(buf.Bytes(), "\n"))
	body = body[:len(body)-1] // the closing brace moves to the end
	r.Hash, r.Sig = sum(body), noSig
	if key != nil {
		r.Sig = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, signed(r.Hash)))
	}
	return append(body, hashKey+r.Hash+sigKey+r.Sig+`"}`...), nil
}

// Split takes a line apart without judging it.
func Split(line []byte) (body []byte, hash, sig string, ok bool) {
	if len(line) <= tailLen {
		return nil, "", "", false
	}
	cut := len(line) - tailLen
	t := string(line[cut:])
	if !strings.HasPrefix(t, hashKey) || t[len(hashKey)+64:len(hashKey)+64+len(sigKey)] != sigKey || t[tailLen-2:] != `"}` {
		return nil, "", "", false
	}
	return line[:cut], t[len(hashKey) : len(hashKey)+64], t[len(hashKey)+64+len(sigKey) : tailLen-2], true
}

// Parse reads a line's record without judging it.
func Parse(line []byte) (*Record, bool) {
	body, hash, sig, ok := Split(line)
	if !ok {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(append(body[:len(body):len(body)], '}')))
	d.UseNumber()
	r := &Record{}
	if d.Decode(r) != nil {
		return nil, false
	}
	r.Hash, r.Sig = hash, sig
	return r, true
}
