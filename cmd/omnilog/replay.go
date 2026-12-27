package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/jagp/omnilog/internal/ledger"
	"github.com/jagp/omnilog/internal/machine"
	"github.com/jagp/omnilog/internal/replay"
	"github.com/jagp/omnilog/internal/store"
)

const maskVar = "OMNILOG_REPLAY_MASK"

const replayHelp = `Run a recorded session again and compare every file with the record.

  omnilog replay --image <image> [log]   in a new container without network (needs Docker)
  omnilog replay --here --into <folder> [log]
                                         right on this machine: the recorded commands
                                         really run, with your rights. For machines that
                                         are thrown away, such as a CI runner.

The image must hold the tools the session used. If it also holds a clean checkout at the
project's path, that checkout's .git and installed packages are used.

Every removed secret is replaced by the same stand-in in all places. A command that needs
the real value (its length, its digest) can have it back with --secrets.

`

// replayCmd exits 0 when every file matches, 1 when one does not, 2 when it could not run.
func replayCmd(args []string) int {
	fs := flag.NewFlagSet("replay", flag.ExitOnError)
	image := fs.String("image", "", "Docker image to replay in")
	here := fs.Bool("here", false, "run on this machine instead of in a container")
	into := fs.String("into", "", "folder to replay in (default: the recorded project path)")
	over := fs.Bool("over", false, "the folder holds a clean checkout: keep its .git and installed packages")
	session := fs.String("session", "", "session to replay (default: the last one)")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	quiet := fs.Bool("quiet", false, "do not print each step")
	secrets := fs.String("secrets", "", "file with the real values of removed secrets, such as the .env file (optional)")
	limit := fs.Duration("timeout", 10*time.Minute, "longest time for one command")
	fs.Usage = func() { fmt.Fprint(os.Stderr, replayHelp); fs.PrintDefaults() }
	fs.Parse(args)
	t, err := logArg(fs)
	if err != nil {
		return fail(err)
	}
	if !*here {
		if *image == "" {
			fs.Usage()
			return 2
		}
		var pass []string
		fs.Visit(func(f *flag.Flag) {
			if f.Name != "image" && f.Name != "secrets" && f.Name != "into" && f.Name != "over" {
				pass = append(pass, "--"+f.Name+"="+f.Value.String())
			}
		})
		return inContainer(*image, t.Log, t.Dir, *secrets, pass)
	}
	data, err := os.ReadFile(t.Log)
	if err != nil {
		return fail(err)
	}
	rep := ledger.Verify(data, ledger.Checks{})
	if !rep.OK() {
		return fail(fmt.Errorf("the log was altered (%s); a replay of it would prove nothing", rep.Problems[0].Text))
	}
	o := replay.Options{Records: rep.Parsed, Store: store.Store{Dir: filepath.Join(t.Dir, "objects")},
		Session: *session, Into: *into, Over: *over, Timeout: *limit, Mask: machine.Peek().Mask,
		Hidden: filepath.Base(t.Dir) == ".omnilog", Log: t.Log}
	if *secrets != "" {
		if o.Known, err = os.ReadFile(*secrets); err != nil {
			return fail(err)
		}
	}
	if m, err := hex.DecodeString(os.Getenv(maskVar)); err == nil && len(m) == 32 {
		o.Mask = m
	}
	os.Unsetenv(maskVar)
	if !*quiet {
		o.Trace = func(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...) }
	}
	res, err := replay.Run(o)
	if err != nil {
		return fail(err)
	}
	if *asJSON {
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(b))
	} else {
		fmt.Print(replayText(res))
	}
	if !res.Match {
		return 1
	}
	return 0
}

func replayText(r *replay.Result) string {
	var b strings.Builder
	if r.Match {
		fmt.Fprintf(&b, "IDENTICAL  all %d files match", r.Files)
	} else {
		fmt.Fprintf(&b, "DIFFERENT  %d of %d files do not match", len(r.Differ), r.Files)
	}
	fmt.Fprintf(&b, " after %d commands run and %d files written; the session had changed %d\n", r.Ran, r.Written, r.Changed)
	for i, d := range r.Differ {
		if i == 20 {
			fmt.Fprintf(&b, "  ... and %d more\n", len(r.Differ)-i)
			break
		}
		fmt.Fprintf(&b, "  %s: %s\n", d.Path, d.Why)
	}
	if len(r.Uses) > 0 {
		fmt.Fprintf(&b, "Commands in it use: %s. Such results cannot be made again from a record.\n", strings.Join(r.Uses, ", "))
	}
	if r.Applied > 0 {
		fmt.Fprintf(&b, "%d change(s) were put in place from the log, because no recorded command makes them.\n", r.Applied)
	}
	if r.Loose > 0 {
		fmt.Fprintf(&b, "%d removed secret(s) could be compared by place only, in", r.Loose)
		for i, d := range r.Unsure {
			if i == 5 {
				fmt.Fprintf(&b, " and %d more", len(r.Unsure)-i)
				break
			}
			fmt.Fprintf(&b, " %s", d.Path)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// inContainer starts this same program inside the image, with no network. It mounts the
// log read-only and hands over the key for secret fingerprints, never the signing key.
func inContainer(image, log, dir, secrets string, pass []string) int {
	self, err := linuxSelf()
	if err != nil {
		return fail(err)
	}
	data, err := os.ReadFile(log)
	if err != nil {
		return fail(err)
	}
	project := ""
	for _, r := range ledger.Verify(data, ledger.Checks{}).Parsed {
		if p, ok := r.Info["project"].(string); ok {
			project = p
		}
	}
	if !path.IsAbs(project) {
		return fail(errors.New("a session recorded on Windows cannot run in a Linux container; use --here on a Windows machine"))
	}
	mount := path.Join("/omnilog", filepath.Base(log)+".d")
	if filepath.Base(dir) == ".omnilog" {
		mount = "/omnilog/.omnilog"
	}
	run := []string{"run", "--rm", "--init", "--network", "none", "-e", maskVar, "-v", self + ":/omnilog/bin:ro"}
	if mount == "/omnilog/.omnilog" {
		run = append(run, "-v", dir+":"+mount+":ro")
		mount += "/" + filepath.Base(log)
	} else {
		run = append(run, "-v", dir+":"+mount+":ro", "-v", log+":/omnilog/"+filepath.Base(log)+":ro")
		mount = "/omnilog/" + filepath.Base(log)
	}
	if secrets != "" {
		abs, err := filepath.Abs(secrets)
		if err != nil {
			return fail(err)
		}
		run = append(run, "-v", abs+":/omnilog/secrets:ro")
		pass = append(pass, "--secrets=/omnilog/secrets")
	}
	run = append(run, "--entrypoint", "/omnilog/bin", image, "replay", "--here", "--over")
	run = append(append(run, pass...), mount)
	c := exec.Command("docker", run...)
	c.Env = append(os.Environ(), maskVar+"="+hex.EncodeToString(machine.Peek().Mask))
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	if err := c.Run(); err != nil {
		var x *exec.ExitError
		if errors.As(err, &x) {
			return x.ExitCode()
		}
		return fail(err)
	}
	return 0
}

func linuxSelf() (string, error) {
	self, err := os.Executable()
	if err != nil || runtime.GOOS == "linux" {
		return self, err
	}
	p := filepath.Join(filepath.Dir(self), "omnilog-linux-"+runtime.GOARCH)
	_, err = os.Stat(p)
	return p, err
}
