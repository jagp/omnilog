package watch

import (
	"bytes"
	"path"
	"strconv"
	"strings"
)

// Index is the last look at a project: for each folder, one block of text with a line per
// file, `name TAB stat TAB content name`. A folder whose stats give the same text is
// unchanged, so a look decodes and rewrites only the folders where something happened.
type Index struct{ dirs map[string][]byte }

func Load(b []byte) *Index {
	x := &Index{dirs: map[string][]byte{}}
	for len(b) > 0 && b[0] == '>' {
		nl := bytes.IndexByte(b, '\n')
		if nl < 0 {
			break
		}
		dir := unquoted(string(b[1:nl]))
		b = b[nl+1:]
		end := len(b)
		if len(b) > 0 && b[0] == '>' {
			end = 0
		} else if i := bytes.Index(b, []byte("\n>")); i >= 0 {
			end = i + 1
		}
		x.dirs[dir] = b[:end:end]
		b = b[end:]
	}
	return x
}

func (x *Index) Bytes() []byte {
	n := 0
	for d, s := range x.dirs {
		n += len(d) + len(s) + 8
	}
	out := make([]byte, 0, n)
	for d, s := range x.dirs {
		out = append(append(quoted(append(out, '>'), d), '\n'), s...)
	}
	return out
}

// Tree lists every file of the index.
func (x *Index) Tree() Tree {
	t := Tree{}
	for d, s := range x.dirs {
		for _, e := range decodeSection(d, s) {
			t[e.Path] = e
		}
	}
	return t
}

func appendStat(out []byte, e *Entry) []byte {
	out = append(quoted(out, path.Base(e.Path)), '\t')
	out = append(append(out, e.Mode...), ' ')
	out = append(strconv.AppendInt(out, e.Size, 10), ' ')
	out = append(strconv.AppendInt(out, e.Mtime, 10), ' ')
	out = append(strconv.AppendInt(out, e.Ctime, 10), ' ')
	return append(strconv.AppendUint(out, e.Inode, 10), '\t')
}

// sectionSame reports whether the stats of es are exactly those in the block.
func sectionSame(sec []byte, es []Entry) bool {
	var buf [512]byte
	for i := range es {
		want := appendStat(buf[:0], &es[i])
		if !bytes.HasPrefix(sec, want) {
			return false
		}
		nl := bytes.IndexByte(sec, '\n')
		if nl < 0 {
			return false
		}
		sec = sec[nl+1:]
	}
	return len(sec) == 0
}

func encodeSection(es []Entry) []byte {
	out := make([]byte, 0, 160*len(es))
	for i := range es {
		if es[i].Hash == "" {
			continue
		}
		out = append(appendStat(out, &es[i]), es[i].Hash...)
		if es[i].Big {
			out = append(out, '!')
		}
		out = append(out, '\n')
	}
	return out
}

func decodeSection(dir string, sec []byte) []Entry {
	var out []Entry
	for _, l := range strings.Split(string(sec), "\n") {
		f := strings.Split(l, "\t")
		if len(f) != 3 {
			continue
		}
		s := strings.Split(f[1], " ")
		if len(s) != 5 {
			continue
		}
		e := Entry{Path: unquoted(f[0]), Mode: s[0], Hash: strings.TrimSuffix(f[2], "!"), Big: strings.HasSuffix(f[2], "!")}
		if dir != "" {
			e.Path = dir + "/" + e.Path
		}
		e.Size, _ = strconv.ParseInt(s[1], 10, 64)
		e.Mtime, _ = strconv.ParseInt(s[2], 10, 64)
		e.Ctime, _ = strconv.ParseInt(s[3], 10, 64)
		e.Inode, _ = strconv.ParseUint(s[4], 10, 64)
		out = append(out, e)
	}
	return out
}
