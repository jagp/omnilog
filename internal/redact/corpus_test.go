package redact

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// TestCorpus reports what is redacted in real source trees, to judge false positives:
//
//	REDACT_CORPUS=/usr/lib/python3.12:/opt/node22 go test -run TestCorpus -v ./internal/redact
func TestCorpus(t *testing.T) {
	dirs := os.Getenv("REDACT_CORPUS")
	if dirs == "" {
		t.Skip("REDACT_CORPUS not set")
	}
	only, max := os.Getenv("REDACT_KIND"), 12
	fmt.Sscan(os.Getenv("REDACT_SHOW"), &max)
	for _, dir := range strings.Split(dirs, ":") {
		initTables()
		bytes, files, hitFiles := 0, 0, 0
		var spent time.Duration
		count := map[string]int{}
		show := map[string][]string{}
		filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil || len(b) > 8<<20 || strings.IndexByte(string(b[:min(len(b), 8192)]), 0) >= 0 {
				return nil
			}
			r := New(Options{Key: []byte("k")})
			s := string(b)
			at := time.Now()
			sp := r.spans(s, false)
			spent += time.Since(at)
			files++
			bytes += len(b)
			if len(sp) > 0 {
				hitFiles++
			}
			for _, x := range sp {
				count[x.kind]++
				if only != "" && only != x.kind {
					continue
				}
				if n := count[x.kind]; n%max == 0 || len(show[x.kind]) < 4 {
					l := strings.ReplaceAll(s[max0(x.s-50):x.s]+"\x1b[31m"+s[x.s:min(x.e, x.s+90)]+"\x1b[0m"+s[x.e:min(len(s), x.e+25)], "\n", "⏎")
					show[x.kind] = append(show[x.kind], strings.TrimPrefix(p, dir)+": "+l)
				}
			}
			return nil
		})
		total := 0
		var kinds []string
		for k, n := range count {
			total += n
			kinds = append(kinds, k)
		}
		sort.Slice(kinds, func(i, j int) bool { return count[kinds[i]] > count[kinds[j]] })
		mb := float64(bytes) / 1e6
		t.Logf("%s: %d files, %.1f MB, %.0f MB/s, %d hits, %.1f per MB, %d files with hits", dir, files, mb, mb/spent.Seconds(), total, float64(total)/mb, hitFiles)
		for _, k := range kinds {
			t.Logf("  %s %d", k, count[k])
			for i, l := range show[k] {
				if i < 40 {
					t.Logf("      %s", l)
				}
			}
		}
	}
}

// TestWhy prints what the rules find in one file, REDACT_FILE, before anything is replaced.
func TestWhy(t *testing.T) {
	b, err := os.ReadFile(os.Getenv("REDACT_FILE"))
	if err != nil {
		t.Skip("REDACT_FILE not set")
	}
	sc := scanner{s: string(b)}
	sc.scan()
	for _, x := range sc.spans {
		t.Logf("%d %s global=%v %q in %q", x.s, x.kind, x.global, x.value(sc.s), sc.s[max0(x.s-60):min(len(b), x.e+20)])
	}
}

func max0(i int) int { return max(i, 0) }
