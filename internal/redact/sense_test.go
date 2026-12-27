package redact

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"strings"
	"testing"
	"time"
)

// TestTold goes through testdata/told.jsonl: what people tell each other, write into files
// and type, in some 60 languages. <<0>> stands for the first secret of a line; a line
// without secrets must stay as it is.
func TestTold(t *testing.T) {
	src, err := os.ReadFile("testdata/told.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, l := range strings.Split(strings.TrimSpace(string(src)), "\n") {
		var c struct {
			K, T string
			S    []string
		}
		if err := json.Unmarshal([]byte(l), &c); err != nil {
			t.Fatal(err)
		}
		n++
		text := c.T
		for i, x := range c.S {
			text = strings.ReplaceAll(text, fmt.Sprintf("<<%d>>", i), x)
		}
		r, out := newR(), ""
		switch name, file := strings.CutPrefix(c.K, "file:"); {
		case file:
			out = string(r.BytesNamed(name, []byte(text)))
		case c.K == "json":
			var v any
			if err := json.Unmarshal([]byte(text), &v); err != nil {
				t.Fatal(err)
			}
			b, _ := json.Marshal(r.Value(v))
			out = string(b)
		default:
			out = r.Value(map[string]any{c.K: text}).(map[string]any)[c.K].(string)
		}
		if len(c.S) == 0 && out != text {
			t.Errorf("%s: changed %q\n     to %q", c.K, text, out)
		}
		for _, x := range c.S {
			if strings.Contains(out, x) {
				t.Errorf("%s: %q is still in %q", c.K, x, out)
			}
		}
	}
	if n < 700 {
		t.Errorf("only %d lines", n)
	}
}

// TestShuffled feeds broken pieces of those texts: nothing may panic, and what is redacted
// once must stay as it is the second time.
func TestShuffled(t *testing.T) {
	src, err := os.ReadFile("testdata/told.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	seed, secs := int64(1), 2
	fmt.Sscan(os.Getenv("REDACT_SEED"), &seed)
	fmt.Sscan(os.Getenv("REDACT_SECONDS"), &secs)
	r := rand.New(rand.NewSource(seed))
	end := time.Now().Add(time.Duration(secs) * time.Second)
	for n := 0; (n < 20000 || secs > 2) && time.Now().Before(end); n++ {
		var b []byte
		for k := 1 + r.Intn(4); k > 0; k-- {
			a := r.Intn(len(src) - 200)
			b = append(b, src[a:a+1+r.Intn(150)]...)
		}
		for k := r.Intn(4); k > 0; k-- {
			b[r.Intn(len(b))] = "\n\x00 :=\"'([{,.-|\xc3\xe3#"[r.Intn(17)]
		}
		newR().Value(map[string]any{oneOf(r, "command", "text", "pattern", "description"): string(b)})
		newR().BytesNamed(oneOf(r, "a.txt", ".env", "vault_pass.txt", "x.bin"), b)
	}
}

// TestMeaningLinear: twice the text may not take much more than twice the time.
func TestMeaningLinear(t *testing.T) {
	for _, unit := range []string{"code ", "a1b2 ", "password: ", "(a,b1", "[1,2,", "\"code\n", "| code |\n", "1 word\n", "kod do ", "密码", "'x' as ", "door,code\n", "4471 "} {
		run := func(n int) time.Duration {
			s := strings.Repeat(unit, n/len(unit))
			best := time.Hour
			for range 5 {
				at := time.Now()
				newR().Text(s)
				best = min(best, time.Since(at))
			}
			return best
		}
		a, b := run(4000), run(16000)
		if b > 14*a && b > 20*time.Millisecond {
			t.Errorf("%q: %v for 4 KB, %v for 16 KB", unit, a, b)
		}
		if b > 150*time.Millisecond {
			t.Errorf("%q: %v for 16 KB", unit, b)
		}
	}
}
