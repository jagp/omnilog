//go:build unix

package store

import "syscall"

// What was an ordinary file a moment ago may be a symlink or a pipe by now.
const plainFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
