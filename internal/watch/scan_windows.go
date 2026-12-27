package watch

import (
	"os"
	"syscall"
	"unsafe"
)

type osScan struct{ buf []uint64 }

// sys has no change time or file number to give: a look gets those from list.
func sys(os.FileInfo) (int64, uint64) { return 0, 0 }

var getInfoEx = syscall.NewLazyDLL("kernel32.dll").NewProc("GetFileInformationByHandleEx")

// list asks for whole folders at once. Unlike os.ReadDir it also gets the time NTFS notes
// for any change, and the file's number: an edit that keeps the size and puts the old
// modification time back is still seen.
func (s *scan) list(full string, _ bool) error {
	if s.bulk(full) {
		return nil
	}
	return s.fill(full)
}

func (s *scan) bulk(full string) bool {
	d, err := os.Open(full)
	if err != nil {
		return false
	}
	defer d.Close()
	if s.os.buf == nil {
		s.os.buf = make([]uint64, 8<<10) // 64 KB: older systems refuse more
	}
	s.raw, s.items = s.raw[:0], s.items[:0]
	b := unsafe.Slice((*byte)(unsafe.Pointer(&s.os.buf[0])), 8*len(s.os.buf))
	const bothDir, bothDirFirst = 10, 11 // FileIdBothDirectoryInfo, ...RestartInfo
	for class := uintptr(bothDirFirst); ; class = bothDir {
		r, _, e := getInfoEx.Call(d.Fd(), class, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
		if r == 0 {
			return e == syscall.ERROR_NO_MORE_FILES
		}
		for at := 0; ; {
			next := int(le.Uint32(b[at:]))
			if !s.take(b[at:], full) {
				return false
			}
			if next == 0 {
				break
			}
			at += next
		}
	}
}

// take reads one FILE_ID_BOTH_DIR_INFO.
func (s *scan) take(b []byte, full string) bool {
	const nameAt = 104
	n := int(le.Uint32(b[60:]))
	name := unsafe.Slice((*uint16)(unsafe.Pointer(&b[nameAt])), n/2)
	k := item{at: int32(len(s.raw))}
	for _, c := range name {
		if c == 0 || c >= 0x80 {
			s.raw = append(s.raw[:k.at], syscall.UTF16ToString(name)...)
			break
		}
		s.raw = append(s.raw, byte(c))
	}
	k.n = int32(len(s.raw)) - k.at
	if g := string(s.name(&k)); g == "." || g == ".." {
		s.raw = s.raw[:k.at]
		return true
	}
	attr := le.Uint32(b[56:])
	k.mtime, k.ctime = unixNano(b[24:]), unixNano(b[32:])
	k.size, k.inode = int64(le.Uint64(b[40:])), le.Uint64(b[96:])
	switch {
	case attr&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0:
		// A symlink, a junction, a socket, a file kept elsewhere: Go knows them all.
		fi, err := os.Lstat(full + `\` + string(s.name(&k)))
		if err != nil {
			return false
		}
		f, ok := factsOf(fi)
		switch {
		case ok:
			k.mode = f.mode
		case fi.IsDir():
			k.kind = isDir
		default:
			s.raw = s.raw[:k.at]
			return true
		}
	case attr&syscall.FILE_ATTRIBUTE_DIRECTORY != 0:
		k.kind = isDir
	}
	s.items = append(s.items, k)
	return true
}

func unixNano(b []byte) int64 {
	t := syscall.Filetime{LowDateTime: le.Uint32(b), HighDateTime: le.Uint32(b[4:])}
	return t.Nanoseconds()
}
