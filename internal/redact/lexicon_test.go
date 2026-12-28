package redact

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
)

// TestLexicon checks that lexicon.go is what testdata/lexicon.txt says:
//
//	REDACT_LEXICON=write go test -run TestLexicon ./internal/redact
//
// REDACT_WITHOUT="de fr" leaves languages out, to see what the rules do for one that
// nobody listed.
func TestLexicon(t *testing.T) {
	src, err := os.ReadFile("testdata/lexicon.txt")
	if err != nil {
		t.Fatal(err)
	}
	type entry struct {
		flags          string
		loose, english bool
	}
	all := map[string]*entry{}
	for _, l := range strings.Split(string(src), "\n") {
		f := strings.Fields(l)
		if len(f) < 3 || f[0] == "#" || strings.Contains(" "+os.Getenv("REDACT_WITHOUT")+" ", " "+f[0]+" ") {
			continue
		}
		for _, w := range f[2:] {
			stem := strings.TrimSuffix(w, ".")
			for i := range stem {
				if stem[i] < 'a' || stem[i] > 'z' {
					t.Errorf("%s: %q is not folded", f[0], w)
				}
			}
			if len(stem) > 24 {
				t.Errorf("%q is too long", stem)
			}
			e := all[stem]
			if e == nil {
				e = &entry{}
				all[stem] = e
			}
			fl := f[1]
			if fl == "D" {
				fl = "DM"
			}
			if f[0] == "en" {
				e.english = true
			}
			for _, c := range fl {
				if !strings.ContainsRune(e.flags, c) {
					e.flags += string(c)
				}
			}
			e.loose = e.loose || stem == w && len(stem) > 2
		}
	}
	var words []string
	for w := range all {
		words = append(words, w)
	}
	sort.Strings(words)
	var b strings.Builder
	b.WriteString("package redact\n\n// Made from testdata/lexicon.txt by TestLexicon. Every entry is a word without accents and\n// ending, what it is (see lexFlags), and Z if no ending may follow.\nconst lexicon = \" \" +\n")
	line := "\t\""
	for _, w := range words {
		e := all[w]
		if !e.english && strings.ContainsAny(e.flags, "PKYW") {
			e.flags += "F"
		}
		f := []byte(e.flags)
		sort.Slice(f, func(i, j int) bool { return f[i] < f[j] })
		x := w + string(f)
		if !e.loose {
			x += "Z"
		}
		if len(line)+len(x) > 150 {
			b.WriteString(line + "\" +\n")
			line = "\t\""
		}
		line += x + " "
	}
	b.WriteString(line + "\"\n")
	// The tables for finding a word in it, made here so that a hook does not have to.
	var at []int
	var start [512]uint64
	for i, p := 0, 1; i < len(words); i++ {
		w := words[i]
		for ; len(at) <= int(w[0]-'a'); at = append(at, p) {
		}
		if len(w) > 2 {
			k := tri(w[0], w[1], w[2])
			start[k>>6] |= 1 << (k & 63)
		}
		p += len(w) + len(all[w].flags) + 1
		if !all[w].loose {
			p++
		}
		if i == len(words)-1 {
			for ; len(at) < 27; at = append(at, p) {
			}
		}
	}
	b.WriteString("\n// lexAt is where the words with each first letter begin, lexStart the set of their first three letters.\nvar lexAt = [27]uint16{")
	for i, n := range at {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprint(&b, n)
	}
	b.WriteString("}\n\nvar lexStart = [512]uint64{")
	for i, n := range start {
		if i%8 == 0 {
			b.WriteString("\n\t")
		} else {
			b.WriteString(" ")
		}
		fmt.Fprintf(&b, "%#x,", n)
	}
	b.WriteString("\n}\n")
	if os.Getenv("REDACT_LEXICON") == "write" {
		if err := os.WriteFile("lexicon.go", []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	have, _ := os.ReadFile("lexicon.go")
	if strings.ReplaceAll(string(have), "\r", "") != b.String() {
		t.Error("lexicon.go is not what testdata/lexicon.txt says: run REDACT_LEXICON=write go test -run TestLexicon")
	}
}
