package watch

import (
	"os"
	"syscall"
	"unsafe"
)

type osScan struct{ st syscall.Stat_t }

func sys(fi os.FileInfo) (int64, uint64) {
	if s, ok := fi.Sys().(*syscall.Stat_t); ok {
		return s.Ctim.Nano(), s.Ino
	}
	return 0, 0
}

// list reads the names with getdents64 and each file's facts relative to the open folder.
// That spares the kernel the whole path and Go an allocation per file: it takes half the
// time of os.ReadDir and Info.
func (s *scan) list(full string, inside bool) error {
	flags := syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_CLOEXEC
	if inside {
		flags |= syscall.O_NOFOLLOW
	}
	fd, err := open(full, flags)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	if s.raw == nil {
		s.raw = make([]byte, 64<<10)
	}
	s.items = s.items[:0]
	s.raw = s.raw[:cap(s.raw)]
	end := 0
	for {
		if len(s.raw)-end < 32<<10 {
			s.raw = append(s.raw, make([]byte, len(s.raw))...)
			s.raw = s.raw[:cap(s.raw)]
		}
		n, err := syscall.Getdents(fd, s.raw[end:])
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 {
			break
		}
		end += n
	}
	const nameAt = 19 // d_ino 8, d_off 8, d_reclen 2, d_type 1
	for at := 0; at < end; {
		size := int(*(*uint16)(unsafe.Pointer(&s.raw[at+16])))
		k := item{at: int32(at + nameAt), kind: isUnclear}
		for s.raw[at+nameAt+int(k.n)] != 0 {
			k.n++
		}
		switch s.raw[at+18] {
		case syscall.DT_DIR:
			k.kind = isDir
		case syscall.DT_FIFO, syscall.DT_SOCK, syscall.DT_CHR, syscall.DT_BLK:
			k.n = 0
		}
		at += size
		if name := s.name(&k); len(name) == 0 || string(name) == "." || string(name) == ".." {
			continue
		}
		s.items = append(s.items, k)
	}
	if inside && s.marked() {
		return nil // a cache: the caller drops it, so its files need no stat
	}
	const atNoFollow = 0x100 // AT_SYMLINK_NOFOLLOW
	st := &s.os.st
	keep := s.items[:0]
	for _, k := range s.items {
		if k.kind != isDir {
			// RawSyscall: telling Go's scheduler about a call this short costs a quarter of it.
			_, _, e := syscall.RawSyscall6(sysStatAt, uintptr(fd), uintptr(unsafe.Pointer(&s.raw[k.at])), uintptr(unsafe.Pointer(st)), atNoFollow, 0, 0)
			if e == syscall.ENOENT {
				continue
			}
			if e == 0 {
				k.kind = isFile
				k.facts = facts{size: st.Size, mtime: st.Mtim.Nano(), ctime: st.Ctim.Nano(), inode: st.Ino}
				switch st.Mode & syscall.S_IFMT {
				case syscall.S_IFLNK:
					k.mode = 2
				case syscall.S_IFREG:
					if st.Mode&0o100 != 0 {
						k.mode = 1
					}
				case syscall.S_IFDIR:
					k.kind = isDir
				default:
					continue
				}
			}
		}
		keep = append(keep, k)
	}
	s.items = keep
	return nil
}
