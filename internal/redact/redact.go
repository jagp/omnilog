// Package redact removes secrets from anything omnilog is about to store.
//
// Contract (callers depend on exactly this):
//
//	r := redact.New(redact.Options{Key: key, Known: known, Hashes: hashes})
//	r.Learn(texts...)            // phase 1: find secret values in every part of an action
//	out := r.Text(s)             // phase 2: replace every secret, wherever it appears
//	out := r.Value(anyJSON)      // same for decoded JSON; an object key gives its value context
//	hits := r.Hits()             // what was replaced: id, kind, count (never the value)
//
// A secret becomes the placeholder [[omnilog:<kind>:<id>]]. <id> is the first 12 hex
// digits of HMAC-SHA256(Key, value), so the same secret always gets the same placeholder
// and nobody without the key can test a guess against the log.
//
// How it works: scan (scan.go) walks the text once and yields spans, from known token
// formats (formats.go), from context such as `password=` or `mysql -p` (context.go,
// shell.go), and from randomness measured against a small model of ordinary text
// (entropy.go). Values that are distinctive enough are then looked for everywhere, also
// in encoded forms (match.go).
package redact

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"
)

// Known is a value that is secret because of where it lives (an env var, a .env file).
type Known struct{ Name, Value string }

type Options struct {
	Key    []byte
	Known  []Known
	Hashes map[string]string // id -> kind of secrets found by earlier actions
	// Safe texts are known not to be secret: the project folder, home, the temporary
	// folder. Nothing in them is redacted wherever they stand, written with either slash,
	// JSON-escaped backslashes or another case of the drive letter. What is around them
	// is still examined. Texts of fewer than four characters are ignored.
	Safe []string
}

type Hit struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	Count int    `json:"n"`
}

// ID is the keyed fingerprint of a secret value.
func ID(key []byte, value string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(value))
	return hex.EncodeToString(m.Sum(nil))[:12]
}

// Placeholder is the text that stands where a secret was.
func Placeholder(kind, id string) string { return "[[omnilog:" + kind + ":" + id + "]]" }

const phOpen = "[[omnilog:"

// Redactor finds and replaces secrets. All methods are safe for concurrent use.
type Redactor struct {
	key    []byte
	mu     sync.RWMutex
	ids    map[string]string // value -> id
	kinds  map[string]string // id -> kind used in placeholders (first one wins)
	found  map[string]string // id -> kind of values distinctive enough to match anywhere
	hits   map[string]int
	m      matcher
	hashes map[string]string
	neg    []atomic.Uint64 // tokens already known not to be in hashes
	mac    sync.Pool
	git    atomic.Bool // bare object ids are expected
	digest atomic.Bool // bare digests are expected
	safe   []safeText
}

// New returns a Redactor. It is cheap: no pattern is compiled here.
func New(o Options) *Redactor {
	initTables()
	r := &Redactor{
		key:   append([]byte(nil), o.Key...),
		ids:   map[string]string{},
		kinds: map[string]string{},
		found: map[string]string{},
		hits:  map[string]int{},
	}
	r.mac.New = func() any { return hmac.New(sha256.New, r.key) }
	if len(o.Hashes) > 0 {
		r.hashes = make(map[string]string, len(o.Hashes))
		for id, k := range o.Hashes {
			k = cleanKind(k)
			r.hashes[id], r.kinds[id], r.found[id] = k, k, k
		}
		r.neg = make([]atomic.Uint64, 1<<14)
	}
	for _, s := range o.Safe {
		r.safe = addSafe(r.safe, s)
	}
	for _, k := range o.Known {
		r.learnKnown(k)
	}
	return r
}

func cleanKind(k string) string {
	ok := k != "" && len(k) <= 40
	for i := 0; ok && i < len(k); i++ {
		c := k[i]
		ok = c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-'
	}
	if !ok {
		return "secret"
	}
	return k
}

func (r *Redactor) learnKnown(k Known) {
	v := strings.TrimSpace(k.Value)
	if len(v) < 6 || strings.Contains(v, phOpen) || r.isSafe(v) {
		return
	}
	cls := 0
	if len(k.Name) < 100 {
		cls = classify(k.Name)
	}
	// A value that itself holds a secret (a URL with a password, JSON) gives up that part.
	sc := scanner{s: v, safe: r.safeIn(v)}
	sc.scan()
	sc.spans = guard(v, sc.spans, sc.safe)
	for _, sp := range sc.spans {
		if sp.global {
			r.learn(sp.value(v), sp.kind)
		}
	}
	if cls >= 2 && !isPath(v) && !commonWord(v) && !allSame(v) && !isRef(v, '\'') {
		r.learn(v, "known")
	} else if !plainValue(v) {
		r.learn(v, "known")
	}
}

// id returns the fingerprint of v, remembering it.
func (r *Redactor) id(v string) string {
	m := r.mac.Get().(hash.Hash)
	m.Reset()
	m.Write(unsafe.Slice(unsafe.StringData(v), len(v)))
	var b [32]byte
	m.Sum(b[:0])
	r.mac.Put(m)
	return hex.EncodeToString(b[:6])
}

// learn makes v a value to replace wherever it appears.
func (r *Redactor) learn(v, kind string) {
	r.mu.RLock()
	_, ok := r.ids[v]
	r.mu.RUnlock()
	if ok || !distinctive(v) {
		return
	}
	v = strings.Clone(v)
	id := r.id(v)
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.ids[v]; ok {
		return
	}
	r.ids[v] = id
	if k, ok := r.kinds[id]; ok {
		kind = k
	} else {
		r.kinds[id] = kind
	}
	r.found[id] = kind
	r.m.add(v, id)
}

// Learn finds the secrets in texts so that later calls replace them everywhere, also
// where nothing around them gives them away.
func (r *Redactor) Learn(texts ...string) {
	if failClosed {
		defer func() { _ = recover() }() // Text will fail on it too, and closed
	}
	for _, s := range texts {
		r.noteCommands(s)
		sc := scanner{s: s, git: r.git.Load(), digest: r.digest.Load(), safe: r.safeIn(s)}
		sc.scan()
		r.learnSpans(s, guard(s, sc.spans, sc.safe))
		if r.hashes != nil {
			r.hashSpans(s, func(int, int, string) {})
		}
	}
}

// noteCommands remembers that an action runs git or a checksum tool, whose output is
// bare hex that is not secret.
func (r *Redactor) noteCommands(s string) {
	if len(s) > 1<<14 {
		return
	}
	if strings.Contains(s, "git ") {
		r.git.Store(true)
	}
	if strings.Contains(s, "sum ") || strings.Contains(s, "dgst") || strings.Contains(s, "Get-FileHash") {
		r.digest.Store(true)
	}
}

func (r *Redactor) learnSpans(s string, sp []span) {
	r.mu.RLock()
	if len(sp) > 0 && len(r.m.pats) > 0 {
		// Something already known, perhaps encoded, is not a new secret.
		k := 0
		for _, x := range r.m.find(s, nil) {
			for k < len(sp) && sp[k].e <= x.s {
				k++
			}
			for j := k; j < len(sp) && sp[j].s < x.e; j++ {
				if l := &sp[j]; x.s >= l.s && x.e <= l.e && 3*(x.e-x.s) >= 2*(l.e-l.s) {
					l.id, l.global, l.more = x.id, false, nil
				}
			}
		}
	}
	r.mu.RUnlock()
	for _, x := range sp {
		if x.global {
			r.learn(x.value(s), x.kind)
		}
		for _, v := range x.more {
			r.learn(v, x.kind)
		}
	}
}

// Text returns s with every secret replaced.
func (r *Redactor) Text(s string) string { return r.text(s, false) }

// failClosed turns a panic, which would be a bug here, into the loss of one text rather
// than of the session or a secret. Tests switch it off.
var failClosed = true

const failed = "[[omnilog: text dropped, redaction failed]]"

func (r *Redactor) text(s string, lite bool) (out string) {
	if failClosed {
		defer func() {
			if recover() != nil {
				out = failed
			}
		}()
	}
	sp := r.spans(s, lite)
	return r.settle(s, sp, lite)
}

// settle replaces sp in s, then looks again at what the replacing may have uncovered:
// that is also what makes redaction idempotent.
func (r *Redactor) settle(s string, sp []span, lite bool) string {
	for i := 0; i < 6 && len(sp) > 0; i++ {
		var near [][2]int // around each replacement, in the new text
		if len(s) > 64<<10 && len(sp) < len(s)>>13 {
			shift := 0
			for _, x := range sp {
				n := len(r.placeholderText(s, x))
				near = append(near, [2]int{x.s + shift, x.s + shift + n})
				shift += n - (x.e - x.s)
			}
		}
		s = r.build(s, sp)
		if near == nil {
			sp = r.spans(s, lite)
			continue
		}
		sp = nil
		code := scanner{s: s}
		code.isCode()
		for k := 0; k < len(near); {
			a, b := lineStart(s, near[k][0]), lineEnd(s, near[k][1])
			for k++; k < len(near) && near[k][0] <= b; k++ {
				b = lineEnd(s, near[k][1])
			}
			for _, x := range r.spansIn(s[a:b], lite, code.code) {
				if x.val == "" && x.id == "" {
					x.val = s[a+x.s : a+x.e]
				}
				x.s, x.e = x.s+a, x.e+a
				sp = append(sp, x)
			}
		}
	}
	return s
}

const nearby = 4 << 10

// lineStart returns the start of a line at least `nearby` before i, lineEnd the end of
// one as far after it, as long as lines have a sane length.
func lineStart(s string, i int) int {
	i = max(0, i-nearby)
	for lim := max(0, i-1<<16); i > lim && s[i-1] != '\n'; {
		i--
	}
	return i
}

func lineEnd(s string, i int) int {
	i = min(len(s), i+nearby)
	for lim := min(len(s), i+1<<16); i < lim && s[i] != '\n'; {
		i++
	}
	return i
}

// spans returns the non-overlapping, sorted parts of s to replace, with val and id set.
func (r *Redactor) spans(s string, lite bool) []span { return r.spansIn(s, lite, 0) }

func (r *Redactor) spansIn(s string, lite bool, code int8) []span {
	if len(s) < 4 {
		return nil
	}
	sc := scanner{s: s, lite: lite, code: code, git: r.git.Load(), digest: r.digest.Load(), safe: r.safeIn(s)}
	sc.scan()
	sp := guard(s, sc.spans, sc.safe)
	if len(sp) > 0 {
		r.learnSpans(s, sp)
	}
	if r.hashes != nil {
		r.hashSpans(s, func(a, b int, kind string) {
			sp = append(sp, span{s: a, e: b, kind: kind})
		})
	}
	r.mu.RLock()
	if len(r.m.pats) > 0 {
		sp = r.m.find(s, sp)
	}
	r.mu.RUnlock()
	if len(sp) == 0 {
		return nil
	}
	return merge(guard(s, sp, sc.safe))
}

// guard takes existing placeholders and safe texts out of the spans.
func guard(s string, sp []span, safe [][2]int) []span {
	if len(sp) == 0 {
		return sp
	}
	ph := append([][2]int(nil), safe...)
	for i := 0; ; {
		j := strings.Index(s[i:], phOpen)
		if j < 0 {
			break
		}
		i += j
		if e := placeholderEnd(s, i); e > 0 {
			ph = append(ph, [2]int{i, e})
			i = e
		} else {
			i += 2
		}
	}
	if len(ph) == 0 {
		return sp
	}
	if len(safe) > 0 {
		sort.Slice(ph, func(i, j int) bool { return ph[i][0] < ph[j][0] })
	}
	var out []span
	for _, x := range sp {
		k := sort.Search(len(ph), func(k int) bool { return ph[k][1] > x.s })
		if k == len(ph) || ph[k][0] >= x.e {
			out = append(out, x)
			continue
		}
		for a := x.s; a < x.e; k++ {
			b := x.e
			if k < len(ph) && ph[k][0] < b {
				b = ph[k][0]
			}
			if b-a >= 4 && !wordy(s[a:b]) {
				out = append(out, span{s: a, e: b, kind: x.kind})
			}
			if k >= len(ph) || b == x.e {
				break
			}
			a = ph[k][1]
		}
	}
	return out
}

// placeholderEnd returns the end of the placeholder that starts at i, or 0.
func placeholderEnd(s string, i int) int {
	if !strings.HasPrefix(s[i:], phOpen) {
		return 0
	}
	j := i + len(phOpen)
	k := j
	for k < len(s) && k-j <= 40 && (s[k] >= 'a' && s[k] <= 'z' || s[k] >= '0' && s[k] <= '9' || s[k] == '-') {
		k++
	}
	if k == j || k+15 > len(s) || s[k] != ':' || s[k+13:k+15] != "]]" {
		return 0
	}
	for _, c := range []byte(s[k+1 : k+13]) {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return 0
		}
	}
	return k + 15
}

func merge(sp []span) []span {
	sort.SliceStable(sp, func(i, j int) bool {
		if sp[i].s != sp[j].s {
			return sp[i].s < sp[j].s
		}
		return sp[i].e > sp[j].e
	})
	out := sp[:0]
	for _, x := range sp {
		if x.e <= x.s {
			continue
		}
		if n := len(out); n > 0 && x.s < out[n-1].e {
			l := &out[n-1]
			switch {
			case x.s == l.s && x.e == l.e:
				if x.id != "" || l.id == "" && l.val == "" {
					l.id, l.val = x.id, x.val
				}
			case x.e > l.e:
				if x.e-x.s > l.e-l.s {
					l.kind = x.kind
				}
				l.e, l.id, l.val = x.e, "", ""
			case x.id != "" && l.id == "" && 3*(x.e-x.s) >= 2*(l.e-l.s): // the same secret, a little more of it
				l.id = x.id
			}
			continue
		}
		out = append(out, x)
	}
	return out
}

func (r *Redactor) build(s string, sp []span) string {
	var b strings.Builder
	b.Grow(len(s) + 24*len(sp))
	at := 0
	for _, x := range sp {
		b.WriteString(s[at:x.s])
		b.WriteString(r.placeholder(s, x))
		at = x.e
	}
	b.WriteString(s[at:])
	return b.String()
}

// placeholder counts a hit and returns what stands for it.
func (r *Redactor) placeholder(s string, x span) string {
	p := r.placeholderText(s, x)
	id := p[len(p)-14 : len(p)-2]
	r.mu.Lock()
	r.hits[id]++
	r.mu.Unlock()
	return p
}

func (r *Redactor) placeholderText(s string, x span) string {
	id := x.id
	if id == "" {
		id = r.id(x.value(s))
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	kind, ok := r.kinds[id]
	if !ok {
		kind = cleanKind(x.kind)
		r.kinds[id] = kind
	}
	return Placeholder(kind, id)
}

// Bytes returns file contents with every secret replaced and every other byte as it was.
// It returns b itself when there is nothing to replace.
func (r *Redactor) Bytes(b []byte) (res []byte) {
	if failClosed {
		defer func() {
			if recover() != nil {
				res = []byte(failed)
			}
		}()
	}
	if len(b) < 4 {
		return b
	}
	if out, ok := r.utf16(b); ok {
		return out
	}
	s := unsafe.String(&b[0], len(b))
	head := s
	if len(head) > 8192 {
		head = head[:8192]
	}
	// Machine code and images: only formats, key blocks and known values, so that
	// chance runs of letters do not corrupt them.
	lite := strings.IndexByte(head, 0) >= 0
	sp := r.spans(s, lite)
	if len(sp) == 0 {
		return b
	}
	return []byte(r.settle(s, sp, lite))
}

// utf16 handles the files Windows PowerShell writes: secrets there have a zero byte
// after every character.
func (r *Redactor) utf16(b []byte) ([]byte, bool) {
	hi := 0
	switch {
	case b[0] == 0xff && b[1] == 0xfe:
		hi = 1
	case b[0] == 0xfe && b[1] == 0xff:
	default:
		return nil, false
	}
	for pass := 0; pass < 6; pass++ {
		n := len(b) / 2
		narrow := make([]byte, n)
		for i := range narrow {
			if b[2*i+hi] == 0 {
				narrow[i] = b[2*i+1-hi]
			} else {
				narrow[i] = 0x80
			}
		}
		s := string(narrow)
		sp := r.spans(s, false)
		if len(sp) == 0 {
			return b, true
		}
		out := make([]byte, 0, len(b)+48*len(sp))
		at := 0
		for _, x := range sp {
			out = append(out, b[at:2*x.s]...)
			for _, c := range []byte(r.placeholder(s, x)) {
				if hi == 1 {
					out = append(out, c, 0)
				} else {
					out = append(out, 0, c)
				}
			}
			at = 2 * x.e
		}
		b = append(out, b[at:]...)
	}
	return b, true
}

// Value redacts decoded JSON. The input is not changed.
func (r *Redactor) Value(v any) any {
	r.learnValue(v, "", 0)
	return r.value(v, "", 0)
}

const maxDepth = 200

// keyed reports whether v is secret because of the name it has in its object.
func (r *Redactor) keyed(key, v string) (string, bool) {
	if key == "" || len(key) > 100 || len(v) > 8192 || strings.Contains(v, phOpen) {
		return "", false
	}
	cls := classify(key)
	if cls == 0 {
		return "", false
	}
	if _, ok := acceptValue(cls, v, '"', ctxData); !ok || r.safeIn(v) != nil {
		return "", false
	}
	return kindOf(cls, key), true
}

func (r *Redactor) learnValue(v any, key string, depth int) {
	if depth > maxDepth {
		return
	}
	switch x := v.(type) {
	case string:
		r.Learn(x)
		if k, ok := r.keyed(key, x); ok {
			r.learn(x, k)
		}
	case map[string]any:
		for k, e := range x {
			r.Learn(k)
			r.learnValue(e, childKey(x, k, key), depth+1)
		}
	case []any:
		for i, e := range x {
			r.learnValue(e, elemKey(x, i, key), depth+1)
		}
	}
}

func (r *Redactor) value(v any, key string, depth int) any {
	if depth > maxDepth {
		return "[[omnilog: nested too deep]]"
	}
	whole := func(s string) (any, bool) {
		if k, ok := r.keyed(key, s); ok {
			return r.placeholder(s, span{s: 0, e: len(s), kind: k}), true
		}
		return nil, false
	}
	switch x := v.(type) {
	case string:
		if p, ok := whole(x); ok {
			return p
		}
		return r.Text(x)
	case json.Number:
		if p, ok := whole(x.String()); ok {
			return p
		}
	case float64:
		if p, ok := whole(fmt.Sprintf("%v", json.Number(jsonFloat(x)))); ok {
			return p
		}
	case int, int64, uint64:
		if p, ok := whole(fmt.Sprint(x)); ok {
			return p
		}
	case map[string]any:
		m := make(map[string]any, len(x))
		for k, e := range x {
			m[r.Text(k)] = r.value(e, childKey(x, k, key), depth+1)
		}
		return m
	case []any:
		a := make([]any, len(x))
		for i, e := range x {
			a[i] = r.value(e, elemKey(x, i, key), depth+1)
		}
		return a
	}
	return v
}

func jsonFloat(f float64) string {
	b, _ := json.Marshal(f)
	return string(b)
}

// childKey picks the name that gives m[k] its meaning: k, or for {"name":N,"value":V}
// the name, or for {"password":{"value":V}} the parent's key.
func childKey(m map[string]any, k, parent string) string {
	switch k {
	case "value", "Value", "default", "data", "content", "val", "stringValue", "text":
		for _, n := range [...]string{"name", "key", "Name", "Key", "id", "field", "variable"} {
			if s, ok := m[n].(string); ok && len(s) <= 100 && classify(s) >= 2 {
				return s
			}
		}
		return parent
	}
	return k
}

// elemKey gives an element of an argument list the meaning of the flag before it.
func elemKey(a []any, i int, parent string) string {
	if i > 0 {
		if f, ok := a[i-1].(string); ok && len(f) > 2 && len(f) < 100 && f[0] == '-' && !strings.ContainsAny(f, "= ") {
			return strings.TrimLeft(f, "-")
		}
		if f, ok := a[i-1].(string); ok && len(a) < 200 {
			if e, ok := a[i].(string); ok && len(f) < 40 && len(e) < 1024 && argSecret(a, i) {
				return "password"
			}
		}
	}
	return parent
}

// Hits lists what was replaced, most frequent first.
func (r *Redactor) Hits() []Hit {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Hit, 0, len(r.hits))
	for id, n := range r.hits {
		out = append(out, Hit{ID: id, Kind: r.kinds[id], Count: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Found returns id -> kind of every secret distinctive enough to be matched without
// context, those from Options.Hashes included. Persist it and pass it back as Hashes.
func (r *Redactor) Found() map[string]string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make(map[string]string, len(r.found))
	for id, k := range r.found {
		out[id] = k
	}
	return out
}
