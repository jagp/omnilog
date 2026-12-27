package watch

import (
	"os"
	"syscall"
	"unsafe"
)

func sys(fi os.FileInfo) (int64, uint64) {
	if s, ok := fi.Sys().(*syscall.Stat_t); ok {
		return s.Ctim.Nano(), s.Ino
	}
	return 0, 0
}

// stat reads one file's facts relative to its open folder, which spares the kernel the
// whole path and Go the FileInfo: half the cost of a look at a large project.
func stat(dir *os.File, k os.DirEntry, p string) (Entry, bool) {
	const noFollow = 0x100 // AT_SYMLINK_NOFOLLOW
	name, err := syscall.BytePtrFromString(k.Name())
	if err != nil {
		return Entry{}, false
	}
	var st syscall.Stat_t
	if _, _, e := syscall.Syscall6(sysStatAt, dir.Fd(), uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&st)), noFollow, 0, 0); e != 0 {
		return statInfo(k, p)
	}
	en := Entry{Path: p, Size: st.Size, Mtime: st.Mtim.Nano(), Ctime: st.Ctim.Nano(), Inode: st.Ino, Mode: "100644"}
	switch st.Mode & syscall.S_IFMT {
	case syscall.S_IFLNK:
		en.Mode = "120000"
	case syscall.S_IFREG:
		if st.Mode&0o100 != 0 {
			en.Mode = "100755"
		}
	default:
		return en, false
	}
	return en, true
}
