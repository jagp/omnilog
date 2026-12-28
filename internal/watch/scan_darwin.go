package watch

import (
	"os"
	"syscall"
	"unsafe"
)

type osScan struct{ buf []byte }

func sys(fi os.FileInfo) (int64, uint64) {
	if s, ok := fi.Sys().(*syscall.Stat_t); ok {
		return s.Ctimespec.Nano(), s.Ino
	}
	return 0, 0
}

// The parts of <sys/attr.h> that list uses.
const (
	sysGetAttrListBulk = 461

	cmnName       = 0x00000001
	cmnObjType    = 0x00000008
	cmnModTime    = 0x00000400
	cmnChgTime    = 0x00000800
	cmnAccessMask = 0x00020000
	cmnFileID     = 0x02000000
	cmnReturned   = 0x80000000
	fileDataLen   = 0x00000200

	cmnAll = cmnName | cmnObjType | cmnModTime | cmnChgTime | cmnAccessMask | cmnFileID

	vReg, vDir, vLnk = 1, 2, 5
)

type attrList struct {
	count, _                      uint16
	common, vol, dir, file, forks uint32
}

// list asks for the names and facts of a whole folder at once, where os.ReadDir and Info
// make one call per file. Anything unexpected in the answer sends the folder the slow way.
func (s *scan) list(full string, inside bool) error {
	if s.bulk(full, inside) {
		return nil
	}
	return s.fill(full)
}

func (s *scan) bulk(full string, inside bool) bool {
	flags := syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_CLOEXEC
	if inside {
		flags |= syscall.O_NOFOLLOW
	}
	fd, err := open(full, flags)
	if err != nil {
		return false
	}
	defer syscall.Close(fd)
	if s.os.buf == nil {
		s.os.buf = make([]byte, 128<<10)
	}
	s.raw, s.items = s.raw[:0], s.items[:0]
	want := attrList{count: 5, common: cmnReturned | cmnAll, file: fileDataLen}
	for {
		n, _, e := syscall.Syscall6(sysGetAttrListBulk, uintptr(fd), uintptr(unsafe.Pointer(&want)), uintptr(unsafe.Pointer(&s.os.buf[0])), uintptr(len(s.os.buf)), 0, 0)
		if e == syscall.EINTR {
			continue
		}
		if e != 0 {
			return false
		}
		if n == 0 {
			return true
		}
		b := s.os.buf
		for ; n > 0; n-- {
			if len(b) < 4 {
				return false
			}
			size := int(le.Uint32(b))
			if size < 24 || size > len(b) || !s.take(b[:size], full) {
				return false
			}
			b = b[size:]
		}
	}
}

// take reads one entry: its length, which attributes it has (5 words), then those, each
// on a 4-byte boundary, in the order of the constants above.
func (s *scan) take(b []byte, full string) bool {
	common, file := le.Uint32(b[4:]), le.Uint32(b[16:])
	const fixed = 24 + 8 + 4 + 16 + 16 + 4 + 8
	if common&cmnAll != cmnAll || len(b) < fixed {
		return false
	}
	at, n := 24+int(int32(le.Uint32(b[24:]))), int(le.Uint32(b[28:]))
	if at < fixed || n < 2 || at+n > len(b) || b[at+n-1] != 0 {
		return false
	}
	k := item{at: int32(len(s.raw)), n: int32(n - 1)}
	k.mtime = int64(le.Uint64(b[36:]))*1e9 + int64(le.Uint64(b[44:]))
	k.ctime = int64(le.Uint64(b[52:]))*1e9 + int64(le.Uint64(b[60:]))
	k.inode = le.Uint64(b[72:])
	switch le.Uint32(b[32:]) {
	case vDir:
		k.kind = isDir
	case vReg:
		if file&fileDataLen == 0 || len(b) < fixed+8 {
			return false
		}
		k.size = int64(le.Uint64(b[fixed:]))
		if le.Uint32(b[68:])&0o100 != 0 {
			k.mode = 1
		}
	case vLnk:
		fi, err := os.Lstat(full + "/" + string(b[at:at+n-1]))
		if err != nil {
			return false
		}
		var ok bool
		if k.facts, ok = factsOf(fi); !ok {
			return false
		}
	default:
		return true // a pipe, a socket, a device
	}
	s.raw = append(s.raw, b[at:at+n-1]...)
	s.items = append(s.items, k)
	return true
}
