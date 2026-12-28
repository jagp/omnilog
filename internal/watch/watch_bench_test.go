package watch

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func tree(b *testing.B, n int) (string, *Index) {
	d := b.TempDir()
	for i := 0; i < n; i++ {
		p := filepath.Join(d, "src", fmt.Sprint("d", i%200), fmt.Sprint("file", i, ".go"))
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(fmt.Sprint(i)), 0o644)
	}
	x := Load(nil)
	Compare(d, "", x, nil, func(_ string, r []byte) (string, error) { return fmt.Sprintf("%064x", len(r)), nil })
	return d, x
}

func BenchmarkWalk(b *testing.B) {
	d, _ := tree(b, 10000)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Walk(d, "")
	}
}
func BenchmarkDecode(b *testing.B) {
	_, x := tree(b, 10000)
	e := x.Bytes()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Load(e)
	}
}
func BenchmarkEncode(b *testing.B) {
	_, x := tree(b, 10000)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		x.Bytes()
	}
}
func BenchmarkCompare(b *testing.B) {
	d, x := tree(b, 10000)
	keep := func(_ string, r []byte) (string, error) { return fmt.Sprintf("%064x", len(r)), nil }
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Compare(d, "", x, nil, keep)
	}
}
