#!/usr/bin/env python3
"""Runs the real Claude Code program with omnilog's hooks, and checks what they recorded.

    python3 tests/e2e/run.py [--work <empty folder to keep>] [--claude <program>] [--symlink]

No API key and no network: a small server on 127.0.0.1 (mock_api.py) plays the model's part
from the script below. Everything else is real: Claude Code reads hooks/hooks.json, starts
the program in bin/, and runs the tools. Exit code 0 means that every check passed.
"""
import argparse, base64, hashlib, json, os, pathlib, platform, re, shutil, statistics, subprocess, sys, tempfile

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE))
from mock_api import Mock

WINDOWS = os.name == "nt"
# Made-up values, in pieces so that no scanner takes this file for a leak.
DOTENV = "Kestrel" + "-Vaulted" + "-7391" + "-quay"
TOKEN = "gh" + "p_" + "R7kQ2mZx9Lw" + "T4vBn8Yc1Hd6Js" + "3Pf5Ga0UeXi"
WRITTEN = "sk_" + "live_" + "51Nq8Wz" + "RtY3uKp7LmXc" + "V2bHs9Df"
SECRETS = [DOTENV, TOKEN, WRITTEN]
MARK = re.compile(r"\[\[omnilog:[a-z0-9_-]+:[0-9a-f]{12}\]\]")

NAMES = "pear\napple\nfig\n"
NOTE = "notes/plan é one.md"
PLAN = "# Plan – naïve ✓\n\n- step one\n- step two\n"
SETTINGS = 'NAME = "demo"\nSTRIPE_KEY = "%s"\n'
BESIDE = 8  # calls that the main conversation and an agent each make at the same time
RUN_SH = '#!/bin/sh\necho "hello $1"\n'
STATUS = "git -c core.quotepath=true status --short"

failures = []


def check(ok, text, detail=""):
    print(("  ok    " if ok else "  FAIL  ") + text + ("" if ok or not detail else f"\n          {detail}"), flush=True)
    if not ok:
        failures.append(text)


def scripts(project):
    """What the model "says", and for each call the files it must be seen to change."""
    at = lambda p: str(project / p)
    n, files, broken = [0], {}, set()

    def call(tool, inp, changes=None, fails=False):
        n[0] += 1
        i = f"toolu_e2e_{n[0]:02d}"
        files[i] = changes  # {path: (before, after)}; None: another call runs beside it
        if fails:
            broken.add(i)
        return tool, i, inp

    def bash(command, changes=None, fails=False, **more):
        return call("Bash", {"command": command, "description": "A scripted step", **more}, changes, fails)

    def agent(prompt, **more):
        return call("Agent", {"description": "A scripted agent", "prompt": prompt, "subagent_type": "general-purpose", **more}, {})

    plan2 = PLAN.replace("step one", "step 1")
    main = [
        [bash("mkdir -p out && sort data/names.txt > out/sorted.txt && wc -l < out/sorted.txt",
              {"out/sorted.txt": (None, "apple\nfig\npear\n")})],
        [call("Write", {"file_path": at(NOTE), "content": PLAN}, {NOTE: (None, PLAN)})],
        [call("Read", {"file_path": at(NOTE)}, {})],
        [call("Edit", {"file_path": at(NOTE), "old_string": "step one", "new_string": "step 1", "replace_all": False}, {NOTE: (PLAN, plan2)})],
        [call("Write", {"file_path": at("app/settings.py"), "content": SETTINGS % WRITTEN}, {"app/settings.py": (None, SETTINGS % WRITTEN)})],
        [bash(f"API_TOKEN={TOKEN}\nprintf 'token = %s\\n' \"$API_TOKEN\" > out/token.ini\ncat .env", {"out/token.ini": (None, f"token = {TOKEN}\n")})],
        [bash("printf partial > out/partial.txt; echo oops >&2; exit 3", {"out/partial.txt": (None, "partial")}, fails=True)],
        # Two calls in one turn.
        [bash("printf a > out/a.txt"), call("Write", {"file_path": at("out/b.txt"), "content": "b\n"})],
        [agent("E2ESUB play your part", run_in_background=False)],
        [bash("sleep 1; printf 'from the background\\n' > out/bg.txt", {}, run_in_background=True)],
        [bash("for i in $(seq 200); do [ -s out/bg.txt ] && break; sleep 0.1; done; cp out/bg.txt out/bg-copy.txt")],
        [bash("mv out/a.txt 'out/re named.txt' && rm out/partial.txt\ncat > out/run.sh <<'END'\n" + RUN_SH + "END\nchmod +x out/run.sh\nsh out/run.sh you > out/ran.txt")],
        [bash(STATUS + " > out/status.txt")],
        [call("PowerShell", {"command": "Set-Content -Path out/ps.txt -Value 'from PowerShell'", "description": "A scripted step"},
              {"out/ps.txt": (None, "from PowerShell\r\n" if WINDOWS else "from PowerShell\n")})],
        # An agent in the background while the main conversation goes on.
        [agent("E2EASYNC play your part", run_in_background=True)],
        *[[bash(f"printf main > out/meanwhile{k}.txt")] for k in range(BESIDE)],
    ]
    first = len(files)
    names2 = NAMES.replace("fig", "quince")
    sub = [
        [bash("mkdir -p sub && printf 'one\\n' > sub/one.txt", {"sub/one.txt": (None, "one\n")})],
        [call("Read", {"file_path": at("data/names.txt")}, {})],
        [call("Edit", {"file_path": at("data/names.txt"), "old_string": "fig", "new_string": "quince", "replace_all": False}, {"data/names.txt": (NAMES, names2)})],
        [bash("cat no-such-file.txt", {}, fails=True)],
    ]
    second = len(files)
    aside = [
        [call("Write", {"file_path": at("sub/late.txt"), "content": "late\n"})],
        [bash("cp sub/late.txt sub/later.txt")],
        *[[call("Write", {"file_path": at(f"sub/more{k}.txt"), "content": f"more {k}\n"})] for k in range(BESIDE)],
    ]
    who = {i: "main" if k < first else "sub" if k < second else "async" for k, i in enumerate(files)}
    return {"E2EMAIN": main, "E2ESUB": sub, "E2EASYNC": aside}, files, broken, who


def make_project(project, env):
    put = {"data/names.txt": NAMES, "README.md": "# Demo\n", ".gitignore": ".env\n.claude/\n", ".env": f"DB_PASSWORD={DOTENV}\nDEBUG=1\n",
           "data/windows.txt": "one\r\ntwo\r\n"}
    for p, text in put.items():
        f = project / p
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(text.encode())
    (project / "data/raw.bin").write_bytes(bytes(range(256)) * 8)
    for a in (["init", "-q"], ["config", "core.autocrlf", "false"], ["add", "-A"],
              ["-c", "user.name=e2e", "-c", "user.email=e2e@localhost", "commit", "-q", "-m", "start"]):
        subprocess.run(["git", *a], cwd=project, env=env, check=True)


def small_env(work, url):
    """Only what the system needs: nothing of the person's, and nothing of a Claude Code
    session that this test may itself run in."""
    keep = ["PATH", "SHELL", "LANG", "LC_ALL", "TERM", "TMPDIR", "CLAUDE_CODE_GIT_BASH_PATH"]
    if WINDOWS:
        keep += ["SystemRoot", "SystemDrive", "windir", "ComSpec", "PATHEXT", "TEMP", "TMP", "OS", "USERNAME", "ProgramFiles",
                 "ProgramFiles(x86)", "ProgramW6432", "ProgramData", "CommonProgramFiles", "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS"]
    env = {k: os.environ[k] for k in keep if os.environ.get(k)}
    home = work / "home"
    for d in (home / "AppData/Roaming", home / "AppData/Local") if WINDOWS else (home,):
        d.mkdir(parents=True, exist_ok=True)
    env.update(HOME=str(home), CLAUDE_CONFIG_DIR=str(work / "config"), ANTHROPIC_BASE_URL=url, ANTHROPIC_API_KEY="not-a-real-key",
               CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1", DISABLE_AUTOUPDATER="1", NO_PROXY="127.0.0.1")
    if WINDOWS:
        env.update(USERPROFILE=str(home), APPDATA=str(home / "AppData/Roaming"), LOCALAPPDATA=str(home / "AppData/Local"),
                   CLAUDE_CODE_USE_POWERSHELL_TOOL="1")
    elif os.geteuid() == 0:
        env["IS_SANDBOX"] = "1"  # as root, --dangerously-skip-permissions is refused without it
    return env


def find_claude(given):
    p = given or shutil.which("claude")
    if not p:
        sys.exit("claude is not installed (npm install -g @anthropic-ai/claude-code)")
    # npm's claude.cmd only starts this program; without cmd.exe between, a time-out ends it.
    exe = pathlib.Path(p).parent / "node_modules/@anthropic-ai/claude-code/bin/claude.exe"
    return str(exe) if p.lower().endswith((".cmd", ".ps1")) and exe.exists() else p


def tree(root):
    out = {}
    for d, dirs, names in os.walk(root):
        dirs[:] = [x for x in dirs if x not in (".git", ".claude")]
        for name in names:
            f = pathlib.Path(d, name)
            out[f.relative_to(root).as_posix()] = (f.read_bytes(), not WINDOWS and bool(f.stat().st_mode & 0o100))
    return out


def waits(events):
    """Time from hook_started to hook_response, by Claude Code's own clock."""
    import datetime
    began, took = {}, []
    for e in events:
        at = e.get("written_at")
        if at and e.get("subtype") == "hook_started":
            began[e["hook_id"]] = at
        elif at and e.get("subtype") == "hook_response" and e["hook_id"] in began:
            a, b = (datetime.datetime.fromisoformat(x.replace("Z", "+00:00")) for x in (began[e["hook_id"]], at))
            took.append((e["hook_event"], (b - a).total_seconds() * 1000))
    return took


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--work", help="work in this folder and keep it")
    ap.add_argument("--claude", help="the Claude Code program (default: from PATH)")
    ap.add_argument("--symlink", action="store_true", help="reach the project through a symbolic link")
    a = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if a.work:
        work = pathlib.Path(a.work).resolve()
        if work.exists() and any(work.iterdir()):
            sys.exit(f"{work} is not empty")
        work.mkdir(parents=True, exist_ok=True)
        run(a, work)
    else:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as t:
            run(a, pathlib.Path(t).resolve())
    print(f"\n{len(failures)} check(s) failed" if failures else "\nAll checks passed")
    sys.exit(1 if failures else 0)


def run(a, work):
    claude = find_claude(a.claude)
    project = work / "my project"
    (work / "real" / "my project" if a.symlink else project).mkdir(parents=True)
    if a.symlink:
        project.symlink_to(work / "real" / "my project", target_is_directory=True)
    # The plugin as people get it, in a folder with a space as well.
    plugin = work / "plug ins" / "omnilog"
    for part in (".claude-plugin", "hooks", "commands", "bin"):
        shutil.copytree(REPO / part, plugin / part)
    omnilog = str(plugin / "bin" / ("omnilog.exe" if WINDOWS else "omnilog"))

    script, files, broken, who = scripts(project)
    mock = Mock(script)
    env = small_env(work, mock.url)
    make_project(project, env)
    before = tree(project)

    version = subprocess.run([claude, "--version"], env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL).stdout.strip()
    print(f"{platform.platform()} {platform.machine()}, Claude Code {version}\n  {claude}")
    out, err = work / "claude-out.jsonl", work / "claude-err.txt"
    with out.open("wb") as o, err.open("wb") as e:
        try:
            code = subprocess.run([claude, "-p", "E2EMAIN play the script", "--plugin-dir", str(plugin), "--dangerously-skip-permissions",
                                   "--output-format", "stream-json", "--verbose", "--include-hook-events", "--debug-file", str(work / "claude-debug.txt")],
                                  cwd=project, env=env, stdin=subprocess.DEVNULL, stdout=o, stderr=e, timeout=300).returncode
        except subprocess.TimeoutExpired:
            code = "none: stopped after 300 s"
    mock.close()
    (work / "mock-requests.txt").write_text("\n".join(mock.log), encoding="utf-8")
    if "PowerShell" not in mock.tools.get("E2EMAIN", []):
        for turn in script["E2EMAIN"]:
            if turn[0][0] == "PowerShell":
                files.pop(turn[0][1])
        print("  --    PowerShell case left out: Claude Code does not offer that tool here")
    calls = {i: (tool, inp) for turns in script.values() for turn in turns for tool, i, inp in turn if i in files}

    print("\nClaude Code")
    check(code == 0, "the session ended by itself", f"exit code {code}; {err.read_text('utf-8', 'replace')[-1500:]}")
    check(set(mock.results) == set(calls), f"all {len(calls)} scripted calls came back with a result", f"missing: {sorted(set(calls) - set(mock.results))}")
    odd = {i: r for i, r in mock.results.items() if r[0] != (i in broken)}
    check(not odd, "each succeeded or failed as scripted", odd)
    events = []
    for line in out.read_text("utf-8", "replace").splitlines():
        try:
            events.append(json.loads(line))
        except ValueError:
            pass
    ran = [e for e in events if e.get("subtype") == "hook_response"]
    bad = [(e["hook_name"], e.get("exit_code"), e.get("stderr") or e.get("output")) for e in ran if e.get("exit_code") != 0 or e.get("stderr")]
    check(ran and not bad, f"Claude Code started {len(ran)} hooks; each ended with code 0 and printed no error", bad[:3])

    folder = project / ".claude" / ".omnilog"
    log = folder / "log.jsonl"
    print("\nThe record")
    if not log.exists():
        return check(False, "there is a log", "the hooks wrote nothing")
    inspect(log, folder, files, broken, who, calls)
    check(any(DOTENV in r[1] for r in mock.results.values()), "the model really was shown the password (so hiding it was tested)")

    print("\nSecrets")
    after = tree(project)
    held = b"".join(c for c, _ in after.values())
    check(all(s.encode() in held for s in SECRETS), "the project's own files hold all planted secrets")
    leaks = []
    for f in [x for root in (folder, work / "config" / "omnilog") for x in root.rglob("*")]:
        body = f.read_bytes() if f.is_file() else b""
        leaks += [f"{f.name}: secret {n + 1}" for n, s in enumerate(SECRETS)
                  if s in f.name or s.encode() in body or base64.b64encode(s.encode())[:-4] in body or s.encode().hex().encode() in body]
    check(not leaks, "omnilog's folders hold none of them", leaks)

    prog = lambda *args: subprocess.run([omnilog, *map(str, args)], cwd=project, env=env, capture_output=True, stdin=subprocess.DEVNULL)
    say = lambda r: (r.stdout + r.stderr).decode("utf-8", "replace")[-3000:]
    print("\nProof")
    r = prog("verify")
    check(r.returncode == 0, "verify accepts the log", say(r))
    whole = log.read_bytes()
    lines = whole.splitlines(keepends=True)
    middle = whole.index(b"sort data/names.txt")
    kept = next(x for x in (folder / "objects").rglob("*") if x.is_file() and x.stat().st_size)
    for what, f, new in (("one changed byte", log, whole[:middle] + b"S" + whole[middle + 1:]),
                         ("a removed record", log, b"".join(lines[:5] + lines[6:])),
                         ("a cut-off end", log, b"".join(lines[:-1])),
                         ("a changed stored file", kept, bytes([kept.read_bytes()[0] ^ 1]) + kept.read_bytes()[1:])):
        old = f.read_bytes()
        f.chmod(0o600)
        f.write_bytes(new)
        r = prog("verify")
        f.write_bytes(old)
        check(r.returncode == 1, f"verify refuses {what}", f"exit code {r.returncode}: {say(r)}")
    r = prog("verify")
    check(r.returncode == 0, "verify accepts the log again once it is put back", say(r))

    print("\nReplay")
    again = work / "played again"
    r = prog("replay", "--here", "--into", again)
    (work / "replay.txt").write_bytes(r.stdout + r.stderr)
    check(r.returncode == 0, "replay says the files are identical", say(r))
    # The same question, asked without omnilog.
    mine, theirs = after, tree(again)
    differ = sorted(p for p in mine.keys() | theirs.keys() if p not in mine or p not in theirs
                    or mine[p][1] != theirs[p][1] or not alike(mine[p][0], theirs[p][0]))
    check(not differ, f"compared here, all {len(mine)} files are identical too (removed secrets apart)", differ)
    check(len(after.keys() - before.keys()) >= 14, f"the session made {len(after.keys() - before.keys())} files, so this was not empty work")

    took = waits(events)
    pre, post = ([ms for e, ms in took if e.startswith(k)] for k in ("PreToolUse", "PostToolUse"))
    if pre and post:
        q = lambda v: f"median {statistics.median(v):.0f} ms, longest {max(v):.0f} ms"
        print(f"\nWaiting for hooks, by Claude Code's clock ({len(before)}-file project)\n  before a call: {q(pre)}\n  after a call:  {q(post)}\n"
              f"  both, median:  {statistics.median(pre) + statistics.median(post):.0f} ms per call")
    else:
        print("\nWaiting for hooks: this Claude Code does not say")


def inspect(log, folder, files, broken, who, calls):
    records = [json.loads(x) for x in log.read_text("utf-8").splitlines()]
    starts, ends = {}, {}
    for r in records:
        if r["event"] in ("call.start", "call.end"):
            (starts if r["event"] == "call.start" else ends).setdefault(r["call"], []).append(r)
    once = lambda d: {i: len(d.get(i, [])) for i in calls if len(d.get(i, [])) != 1}
    check(not once(starts) and not once(ends), f"one start and one end for each of the {len(calls)} calls", f"starts {once(starts)} ends {once(ends)}")
    extra = (starts.keys() | ends.keys()) - calls.keys()
    check(not extra, "and for no other call", extra)

    wrong, args, results, changes = [], [], [], []
    for i, (tool, inp) in calls.items():
        if len(starts.get(i, [])) != 1 or len(ends.get(i, [])) != 1:
            continue
        s, e = starts[i][0], ends[i][0]
        for k, v in inp.items():
            got = s.get("input", {}).get(k)
            if not (same(v, got) if isinstance(v, str) else v == got):
                args.append(f"{i} {tool} {k}: {got!r}")
        if s["tool"] != tool:
            args.append(f"{i}: {s['tool']}")
        if e["ok"] == (i in broken):
            results.append(f"{i} {tool}: ok={e['ok']}")
        wrong.append((i, who[i], s["agent"], e["agent"], s.get("agent_type")))
        if files[i] is not None:
            got = {f["path"]: f for f in e.get("files", [])}
            if got.keys() != files[i].keys():
                changes.append(f"{i} {tool}: {sorted(got)} instead of {sorted(files[i])}")
            for p in got.keys() & files[i].keys():
                for side, text in zip(("before", "after"), files[i][p]):
                    h = got[p].get(side)
                    if text is None:
                        good = h is None
                    elif any(x in text for x in SECRETS):
                        b = next((x.read_bytes() for x in (folder / "objects").rglob("*") if x.is_file() and h and (x.parent.name + x.name).endswith(h)), b"")
                        good = same(text, b.decode("utf-8", "replace"))
                    else:
                        good = h == hashlib.sha256(text.encode()).hexdigest()
                    if not good:
                        changes.append(f"{i} {tool} {p}: {side} is {h}")
    check(not args, "true commands and inputs, with only the secrets replaced", args)
    check(not results, "success and failure are told apart", results)
    ids = {w: {s for _, x, s, _, _ in wrong if x == w} for w in ("main", "sub", "async")}
    good = ids["main"] == {"main"} and all(len(ids[w]) == 1 for w in ids) and len(set.union(*ids.values())) == 3
    check(good and all(s == e and (w == "main" or t == "general-purpose") for _, w, s, e, t in wrong), "each call is under the agent that made it (main and two subagents)", wrong)
    check(not changes, f"files before and after, for the {sum(v is not None for v in files.values())} calls that ran alone", changes)
    seen = {f["path"] for r in records for f in r.get("files", [])}
    need = {"out/a.txt", "out/b.txt", "out/bg.txt", "out/bg-copy.txt", "out/re named.txt", "out/run.sh", "out/status.txt", "sub/late.txt", "sub/later.txt",
            *(f"out/meanwhile{k}.txt" for k in range(BESIDE)), *(f"sub/more{k}.txt" for k in range(BESIDE))}
    check(need <= seen, "files that calls changed side by side are in the record too", need - seen)
    kinds = [r["event"] for r in records]
    check(kinds[:2] == ["log.open", "session.start"] and kinds[-1] == "session.end" and kinds.count("agent.end") == 2 and "response" in kinds,
          "start, agents' ends, responses and end of the session are recorded", kinds)
    lost = [r["info"]["unrecorded"] for r in records if r.get("info", {}).get("unrecorded")]
    check(not lost, "omnilog found no call in Claude Code's transcript that it had missed", lost)


def alike(real, replayed):
    """Equal bytes; where the real file holds a planted secret, the replay may hold any one word."""
    want = re.escape(real)
    for s in SECRETS:
        want = want.replace(re.escape(s.encode()), rb"[!-~]{8,200}?")
    return re.fullmatch(want, replayed, re.S) is not None


def same(text, got):
    """got is text, with each planted secret replaced by a placeholder and nothing else changed."""
    if not isinstance(got, str):
        return False
    for s in SECRETS:
        text = text.replace(s, "\0")
    return MARK.sub("\0", got) == text


if __name__ == "__main__":
    main()
