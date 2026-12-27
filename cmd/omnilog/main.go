// omnilog records what a coding agent did, proves that the record was not altered, and
// replays it. See README.md.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"time"

	"github.com/jagp/omnilog/internal/anchor"
	"github.com/jagp/omnilog/internal/hook"
	"github.com/jagp/omnilog/internal/ledger"
	"github.com/jagp/omnilog/internal/machine"
	"github.com/jagp/omnilog/internal/redact"
)

const version = "2.0.0"

const usage = `omnilog ` + version + ` - a record of what a coding agent did

  omnilog show    [log]   read the record, one line per action
  omnilog verify  [log]   check that nothing was altered, removed or moved
  omnilog replay  [log]   run a session again in a clean place and compare every file
  omnilog anchor  [log]   send the log's fingerprint to the outside place now
  omnilog status          where this project's log is and how it is protected

Add --help to a command for its options. Without [log], the current project's log is used.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usage)
		return
	}
	args := os.Args[2:]
	switch os.Args[1] {
	case "hook":
		runHook()
	case "anchor-now":
		if len(args) == 2 {
			var p ledger.Point
			if json.Unmarshal([]byte(args[1]), &p) == nil {
				wd, _ := os.Getwd()
				if err := anchor.Now(wd, args[0], p); err != nil {
					fmt.Fprintln(os.Stderr, time.Now().UTC().Format(time.RFC3339), clean(err))
				}
			}
		}
	case "show":
		os.Exit(show(args))
	case "verify":
		os.Exit(verify(args))
	case "replay":
		os.Exit(replayCmd(args))
	case "anchor":
		os.Exit(anchorCmd(args))
	case "status":
		os.Exit(status(args))
	case "version", "--version", "-v":
		fmt.Println("omnilog", version)
	case "help", "--help", "-h":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "omnilog: unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
}

// runHook must be incapable of breaking a session: whatever happens, it exits 0 and says
// nothing. Failures go to a file, and the calls they lost are named at the end of the turn.
func runHook() {
	defer os.Exit(0)
	// The process lives for milliseconds: collecting garbage costs more than it frees.
	// The limit is for a session start on a very large project.
	debug.SetGCPercent(-1)
	debug.SetMemoryLimit(512 << 20)
	var err error
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("panic: %v", p)
		}
		if err != nil {
			note(err)
		}
	}()
	var raw []byte
	if raw, err = io.ReadAll(os.Stdin); err == nil && len(raw) > 0 {
		err = hook.Handle(raw, "omnilog "+version)
	}
}

// clean takes secrets out of an error text: git's, for one, can name a remote's password.
func clean(err error) string {
	r := redact.New(redact.Options{Key: machine.Peek().Mask})
	r.Learn(err.Error())
	return r.Text(err.Error())
}

func note(err error) {
	d := machine.ConfigDir()
	if d == "" {
		return
	}
	if f, e := os.OpenFile(filepath.Join(d, "omnilog", "errors.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); e == nil {
		fmt.Fprintf(f, "%s %v\n", time.Now().UTC().Format(time.RFC3339), clean(err))
		f.Close()
	}
}
