package redact

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

var benchKey = []byte("0123456789abcdef0123456789abcdef")

func goSource(tb testing.TB, want int) []byte {
	var b []byte
	for _, dir := range []string{"net/http", "go/types", "encoding/json", "os", "runtime", "strings", "fmt"} {
		fs, _ := filepath.Glob(filepath.Join(runtime.GOROOT(), "src", dir, "*.go"))
		for _, f := range fs {
			if x, err := os.ReadFile(f); err == nil && !strings.HasSuffix(f, "_test.go") {
				b = append(b, x...)
			}
			if len(b) >= want {
				return b[:want]
			}
		}
	}
	if len(b) == 0 {
		tb.Skip("no Go source")
	}
	return b
}

func BenchmarkNew(b *testing.B) {
	k := []Known{{"DB_PASSWORD", "hunter2hunter2"}, {"HOME", "/root"}, {"API_KEY", "s8d7f6s8d7f6s8d7f6s8d7f6"}}
	for b.Loop() {
		New(Options{Key: benchKey, Known: k})
	}
}

// What every hook process pays once.
func BenchmarkTables(b *testing.B) {
	for b.Loop() {
		clear(trigram[:])
		for i := range prefixAt {
			prefixAt[i] = nil
		}
		buildTables()
	}
}

func BenchmarkCommand2KB(b *testing.B) {
	s := "curl -sS -H 'Authorization: Bearer " + "abcD" + "efgh1234ijkl5678' https://api.example.com/v1/x && "
	for len(s) < 2048 {
		s += "go test ./internal/... -run TestSomething -count=1 | tee /tmp/out.txt && git status --short; "
	}
	s = s[:2048]
	b.SetBytes(int64(len(s)))
	for b.Loop() {
		New(Options{Key: benchKey}).Text(s)
	}
}

func BenchmarkOutput100KB(b *testing.B) {
	s := string(goSource(b, 100_000))
	b.SetBytes(int64(len(s)))
	for b.Loop() {
		New(Options{Key: benchKey}).Text(s)
	}
}

func BenchmarkOutput100KBHashes(b *testing.B) {
	s := string(goSource(b, 100_000))
	h := map[string]string{"0123456789ab": "password"}
	b.SetBytes(int64(len(s)))
	for b.Loop() {
		New(Options{Key: benchKey, Hashes: h}).Text(s)
	}
}

func BenchmarkSource(b *testing.B) {
	s := goSource(b, 4_000_000)
	r := New(Options{Key: benchKey, Known: []Known{{"DB_PASSWORD", "hunter2hunter2"}}})
	b.SetBytes(int64(len(s)))
	for b.Loop() {
		r.Bytes(s)
	}
}

func BenchmarkSourceParallel(b *testing.B) {
	s := goSource(b, 4_000_000)
	r := New(Options{Key: benchKey, Known: []Known{{"DB_PASSWORD", "hunter2hunter2"}}})
	b.SetBytes(int64(len(s)))
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			r.Bytes(s)
		}
	})
}
