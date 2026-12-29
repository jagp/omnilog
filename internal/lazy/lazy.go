// Package lazy compiles regular expressions when they are first used. The same program runs
// as a hook, in a new process for each tool call, and must not pay for them there.
package lazy

import (
	"regexp"
	"sync"
)

func Re(pattern string) func() *regexp.Regexp {
	return sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(pattern) })
}
