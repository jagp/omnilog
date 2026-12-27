#!/usr/bin/env python3
"""Plays recorded coding sessions through the real Claude Code on this system, with omnilog
recording, then replays each one twice and compares every file.

  python run_ci.py [--plugin <omnilog folder>] [--work <empty folder>] [--minutes 14] [--part 1/2] [id ...]

The model's part is played by a small server on 127.0.0.1 from scripts/<id>.json: the tool calls
of real sessions, with the paths of this machine put in. The projects come from the public package
registries (sources.py), pinned by SHA-256. A command that fails on this system is part of the
session. No model and no API key is used.

Verdict: identical if omnilog says so and a comparison made here agrees (places where the log
removed a value apart); excluded only if the two replays disagree WITH EACH OTHER on every file
that differs; else FAILED. For machines that are thrown away: the commands really run.
"""
import argparse, collections, concurrent.futures as cf, json, os, pathlib, platform, re, shutil, stat, subprocess, sys, tempfile, threading, time

HERE = pathlib.Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE))
import sources
from mock_api import Mock, blocks

WINDOWS = os.name == "nt"
VERSION = "2.1.358"
SKIP = {".git", "node_modules", "__pycache__", ".tox", ".nox"}
PATHS = {"file_path", "path", "notebook_path"}
servers = threading.Lock()  # sessions that start servers use fixed ports: one at a time


class Player(Mock):
    """mock_api's server, but turns wait for what other agents did, and names that this run gave
    to background tasks take the place of the recorded ones."""

    def __init__(self, scripts, places):
        super().__init__(scripts)
        self.places = places

    def fill(self, x, key=""):
        if isinstance(x, list):
            return [self.fill(y, key) for y in x]
        if isinstance(x, dict):
            return {k: self.fill(v, k) for k, v in x.items()}
        if not isinstance(x, str) or "{{" not in x:
            return x

        def of_task(m):
            said = self.results.get(m[2], (0, ""))[1]
            a = re.search(r"background with ID: (\w+)\. Output is being written to: (.+?\.output)", said)
            b = re.search(r"agentId: (\w+)", said)
            return (a[1 if m[1] == "ID" else 2] if a else b[1] if b else "none").replace("\\", "/")
        x = re.sub(r"\{\{(ID|FILE):(\w+)\}\}", of_task, x)
        for name, p in self.places.items():
            x = x.replace("{{%s}}" % name, str(p) if key in PATHS else p.as_posix())
        return sources.clear(os.path.normpath(x) if key in PATHS else x)

    def reply(self, req):
        first = " ".join(b.get("text", "") for b in blocks(next((m for m in req["messages"] if m["role"] == "user"), {})))
        who = next((k for k in self.scripts if re.search(rf"\b{k}\b", first)), None)
        if not who or not req.get("tools"):
            return [{"type": "text", "text": "ok"}], "aside"
        made = set()
        with self.lock:
            for m in req["messages"]:
                for b in blocks(m):
                    if b["type"] == "tool_use":
                        made.add(b["id"])
                    elif b["type"] == "tool_result":
                        c = b.get("content") or ""
                        self.results[b["tool_use_id"]] = (bool(b.get("is_error")), c if isinstance(c, str) else "\n".join(x.get("text", "") for x in c))
        for n, turn in enumerate(self.scripts[who]):
            if turn["calls"][0][1] not in made:
                until = time.time() + 8
                while time.time() < until and not all(i in self.results for i in turn["after"]):
                    time.sleep(0.05)
                time.sleep(turn["wait"])
                return [{"type": "tool_use", "id": i, "name": t, "input": self.fill(a)} for t, i, a in turn["calls"]], f"{who} turn {n + 1}"
        return [{"type": "text", "text": "Done."}], f"{who} end"


def clean_env():
    """This machine's environment without its secrets and without a surrounding Claude Code."""
    bad = re.compile(r"TOKEN|SECRET|PASSW|CREDENTIAL|ACCESS_KEY|^(CLAUDE|ANTHROPIC|GITHUB|ACTIONS|RUNNER|CCR|OMNILOG|AWS)_|^CLAUDECODE$|^NODE_OPTIONS$|_PROXY_ADDRESS$", re.I)
    env = {k: v for k, v in os.environ.items() if not bad.search(k)}
    env.update(ANTHROPIC_API_KEY="not-a-real-key", CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1", DISABLE_AUTOUPDATER="1", CLAUDE_CODE_MAX_RETRIES="1")
    env["NO_PROXY"] = env["no_proxy"] = ",".join(x for x in (os.environ.get("NO_PROXY"), "127.0.0.1,localhost") if x)
    if os.environ.get("CLAUDE_CODE_GIT_BASH_PATH"):
        env["CLAUDE_CODE_GIT_BASH_PATH"] = os.environ["CLAUDE_CODE_GIT_BASH_PATH"]
    if not WINDOWS and os.geteuid() == 0:
        env["IS_SANDBOX"] = "1"
    return env


def find_claude():
    p = shutil.which("claude")
    if not p:
        subprocess.run([shutil.which("npm"), "install", "-g", f"@anthropic-ai/claude-code@{VERSION}"], check=True)
        p = shutil.which("claude")
    exe = pathlib.Path(p).parent / "node_modules/@anthropic-ai/claude-code/bin/claude.exe"
    return str(exe) if p.lower().endswith((".cmd", ".ps1")) and exe.exists() else p


def git(env, cwd, *a):
    subprocess.run(["git", *a], cwd=cwd, env=env, check=True, stdin=subprocess.DEVNULL, capture_output=True)


def erase(p):
    def force(f, path, _):
        try:
            os.chmod(path, stat.S_IRWXU)
            f(path)
        except OSError:
            pass
    for _ in range(20):
        if not os.path.lexists(p):
            return
        p = pathlib.Path(p)
        if p.is_dir() and not p.is_symlink():
            shutil.rmtree(p, onerror=force)
        else:
            try:
                p.unlink()
            except OSError:
                pass
        if os.path.lexists(p):
            time.sleep(0.5)  # Windows: a program that is ending still holds a file


def unwatched(root):
    """Folders that the log leaves out on purpose: installed packages and caches."""
    out = []
    for d, dirs, names in os.walk(root):
        rel = pathlib.Path(d).relative_to(root)
        if "CACHEDIR.TAG" in names or "pyvenv.cfg" in names:
            out.append(rel)
            dirs[:] = []
            continue
        out += [rel / x for x in dirs if x in SKIP]
        dirs[:] = [x for x in dirs if x not in SKIP and not (x == ".omnilog" and rel.name == ".claude")]
    return out


def tree(root, instead=()):
    out, skip = {}, {root / x for x in unwatched(root)} | {root / ".claude/.omnilog"}
    for d, dirs, names in os.walk(root):
        dirs[:] = [x for x in dirs if pathlib.Path(d, x) not in skip]
        for n in names + [x for x in dirs if os.path.islink(os.path.join(d, x))]:
            f = pathlib.Path(d, n)
            key = f.relative_to(root).as_posix()
            if f.is_symlink():
                out[key] = (b"-> " + os.readlink(f).encode(), False)
            elif f.is_file():
                body = f.read_bytes()
                for a, b in instead:
                    body = body.replace(a, b)
                out[key] = (body, not WINDOWS and bool(f.stat().st_mode & 0o100))
    return out


def patterns(log):
    """Stored contents from which the log removed values. A removed value may be any word."""
    out = []
    for f in (log.parent / "objects").rglob("*"):
        if f.is_file():
            c = f.read_bytes()
            if b"[[omnilog:" in c:
                out.append(re.compile(rb"[^\r\n]{1,600}?".join(re.escape(x) for x in re.split(rb"\[\[omnilog:[a-z0-9_-]+:[0-9a-f]{12}\]\]", c)), re.S))
    return out


def stood_in(replayed):
    """The replayed file as a pattern: each stand-in may be any word, the same one every time."""
    seen, out = set(), []
    for n, x in enumerate(re.split(rb"omnilogStandIn([0-9a-f]{12})", replayed)):
        if n % 2 == 0:
            out.append(re.escape(x))
        else:
            out.append(rb"(?P=s%s)" % x if x in seen else rb"(?P<s%s>[^\r\n]{1,600}?)" % x)
            seen.add(x)
    return re.compile(b"".join(out), re.S) if 0 < len(seen) < 90 else None


def alike(a, b, pats):
    if a == b:
        return True
    if not a or not b or a[1] != b[1]:
        return False
    p = stood_in(b[0])
    return bool(p and p.fullmatch(a[0])) or any(p.fullmatch(a[0]) and p.fullmatch(b[0]) for p in pats)


def one(s, a, claude, omnilog, base, env, deadline):
    script = json.loads((HERE / "scripts" / f"{s['id']}.json").read_text("utf-8"))
    text = json.dumps(script)
    busy = '"run_in_background": true' in text and re.search(r"127\.0\.0\.1|localhost", text)
    with servers if busy else threading.Lock():
        left = deadline - time.time()
        if left < 45:
            return dict(session=s["id"], verdict="not run", reason="no time left")
        t = time.time()
        r = play(s, script["scripts"], text, a, claude, omnilog, base / s["id"], dict(env), min(300, left - 30))
        return dict(r, session=s["id"], lang=s["lang"], seconds=round(time.time() - t))


def play(s, script, text, a, claude, omnilog, work, env, limit):
    P = work / "project"
    sources.fetch(s, P)
    sources.prepare(s, P, env)
    for x in (["init", "-q"], ["config", "core.autocrlf", "false"], ["config", "gc.auto", "0"], ["config", "maintenance.auto", "false"], ["config", "commit.gpgsign", "false"], ["config", "tag.gpgsign", "false"],
              ["config", "user.name", "Test"], ["config", "user.email", "test@localhost"], ["add", "-A"], ["commit", "-qm", "start"]):
        git(env, P, *x)
    shutil.copytree(P / ".git", work / "git-at-start", symlinks=True)
    for d in unwatched(P):
        if d.parts[0] != ".git":
            shutil.copytree(P / d, work / "unwatched" / d, symlinks=True)
    before = tree(P)
    # Files that the session leaves in the shared folder for temporary files.
    roots = {pathlib.Path(tempfile.gettempdir())} | (set() if WINDOWS else {pathlib.Path("/tmp")})
    litter = {r / n for n in re.findall(r"(?<![\w.}])/tmp/([\w.-]*\w)", text) for r in roots}

    def tidy():
        for f in litter:
            erase(f)
        erase(work / "tmp")
        (work / "tmp/scratchpad").mkdir(parents=True)
    tidy()
    mock = Player(script, {"P": P, "UP": work, "TMP": work / "tmp", "HOME": pathlib.Path.home(), "CONFIG": work / "config"})
    env.update(CLAUDE_CONFIG_DIR=str(work / "config"), ANTHROPIC_BASE_URL=mock.url)
    with open(work / "claude.txt", "wb") as o:
        p = subprocess.Popen([claude, "-p", "SCRMAIN play the script", "--plugin-dir", str(a.plugin), "--setting-sources", "project", "--strict-mcp-config", "--dangerously-skip-permissions", "--model", "sonnet"],
                             cwd=P, env=env, stdin=subprocess.DEVNULL, stdout=o, stderr=subprocess.STDOUT)
        try:
            ended = p.wait(limit)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
            ended = "cut off"
    mock.close()
    (work / "requests.txt").write_text("\n".join(mock.log), "utf-8")
    want = [c[1] for v in script.values() for u in v for c in u["calls"]]
    out = dict(calls=f"{sum(i in mock.results for i in want)}/{len(want)}", failed_here=sum(e for e, _ in mock.results.values()), claude=ended)
    log = P / ".claude/.omnilog/log.jsonl"
    if not log.exists():
        return dict(out, verdict="not recorded", reason=(work / "claude.txt").read_text("utf-8", "replace")[-300:])
    after = tree(P)
    out["changed"] = sum(before.get(p) != after.get(p) for p in before.keys() | after.keys())
    out["verify"] = subprocess.run([omnilog, "verify"], cwd=P, env=env, capture_output=True, stdin=subprocess.DEVNULL).returncode
    pats, runs = patterns(log), []
    into = work / "again"
    instead = [(str(into).encode(), str(P).encode()), (into.as_posix().encode(), P.as_posix().encode()),
               (json.dumps(str(into))[1:-1].encode(), json.dumps(str(P))[1:-1].encode())]
    for n in (1, 2):  # the same folder both times: its name must not be what makes them disagree
        tidy()
        erase(into)
        into.mkdir()
        shutil.copytree(work / "git-at-start", into / ".git", symlinks=True)
        if (work / "unwatched").exists():
            shutil.copytree(work / "unwatched", into, symlinks=True, dirs_exist_ok=True)
        try:
            r = subprocess.run([omnilog, "replay", "--here", "--over", "--json", "--into", str(into), str(log)], cwd=work, env=env, capture_output=True, stdin=subprocess.DEVNULL, timeout=300)
            (work / f"replay{n}.json").write_bytes(r.stdout)
            (work / f"replay{n}.txt").write_bytes(r.stderr)
            j = json.loads(r.stdout)
        except (subprocess.TimeoutExpired, ValueError) as e:
            return dict(out, verdict="FAILED", reason=f"replay {n} did not finish: {type(e).__name__} {(work / f'replay{n}.txt').read_text('utf-8', 'replace')[-300:] if (work / f'replay{n}.txt').exists() else ''}")
        runs.append((j, tree(into, instead)))
    erase(into)
    (j, t1), (j2, t2) = runs
    out.update(ran=j.get("ran"), applied=j.get("applied"))
    own = {p for p in after.keys() | t1.keys() if not alike(after.get(p), t1.get(p), pats)}
    differ = own | {d["path"] for d in j["differ"]}
    if not differ and j["match"]:
        removed = sorted(p for p in after if after[p] != t1[p])
        return dict(out, verdict="identical", reason=f"outside removed values in {', '.join(removed[:4])}" if removed else "")
    same = sorted(p for p in differ if t1.get(p) == t2.get(p))
    if same or not differ:
        why = {d["path"]: d.get("why", "") for d in j["differ"]}
        return dict(out, verdict="FAILED", reason="both replays agree with each other and not with the record: " + "; ".join(f"{p} ({why.get(p) or 'seen only by the comparison made here'})" for p in same[:5]))
    return dict(out, verdict="excluded", reason=f"the two replays disagree with each other on all {len(differ)} files: " + ", ".join(sorted(differ)[:5]))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--plugin", type=pathlib.Path, default=next((p for p in HERE.parents if (p / ".claude-plugin").is_dir()), None))
    ap.add_argument("--work", type=pathlib.Path)
    ap.add_argument("--minutes", type=float, default=14)
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--part", default="1/1", help="k/n: play only the k-th of n parts that take about the same time")
    ap.add_argument("ids", nargs="*")
    a = ap.parse_args()
    deadline = time.time() + 60 * a.minutes
    for f in (sys.stdout, sys.stderr):
        f.reconfigure(encoding="utf-8", errors="replace")
    a.plugin = a.plugin.resolve()
    base = (a.work or pathlib.Path(tempfile.mkdtemp())).resolve()
    base.mkdir(parents=True, exist_ok=True)
    env, claude = clean_env(), find_claude()
    omnilog = str(a.plugin / "bin" / ("omnilog.exe" if WINDOWS else "omnilog"))
    if subprocess.run([sys.executable, "-m", "pytest", "--version"], capture_output=True).returncode:
        subprocess.run([sys.executable, "-m", "pip", "install", "-q", "pytest"], check=False)
    todo = [s for s in json.loads((HERE / "projects.json").read_text("utf-8")) if (not a.ids or s["id"] in a.ids) and (HERE / "scripts" / f"{s['id']}.json").exists()]
    k, n = map(int, a.part.split("/"))
    out = [s for s in todo if s.get("skip") and not a.ids]
    todo = sorted((s for s in todo if s not in out), key=lambda s: -(s.get("seconds") or 0))  # the longest first
    parts = [[] for _ in range(n)]
    for s in todo:
        min(parts, key=lambda p: sum(x.get("seconds") or 1 for x in p)).append(s)
    todo = parts[k - 1]
    said = subprocess.run([claude, "--version"], env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL).stdout.strip()
    print(f"{platform.platform()} {platform.machine()}, Claude Code {said}, {len(todo)} sessions", flush=True)

    def safe(s):
        try:
            r = one(s, a, claude, omnilog, base, env, deadline)
        except Exception as e:
            r = dict(session=s["id"], verdict="not recorded", reason=f"{type(e).__name__}: {e}"[:300])
        print(f"{r['session']:<16} {r['verdict']:<12} {r.get('seconds', '-')} s  {r.get('reason', '')[:300]}", flush=True)
        return r
    with cf.ThreadPoolExecutor(a.jobs) as ex:
        rows = list(ex.map(safe, todo))
    if k == 1:
        rows += [dict(session=s["id"], lang=s["lang"], verdict="not run", reason=s["skip"], skip=True) for s in out]
    n = collections.Counter(r["verdict"] for r in rows)
    cell = lambda x: str(x if x is not None else "-").replace("|", "/").replace("\n", " ").replace("\r", "")
    L = [f"### Recorded sessions on {platform.system()} {platform.machine()}", "",
         "| session | language | calls played | of these failed here | files changed | put in from the log | log intact | verdict | reason |", "|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        L.append("| " + " | ".join(cell(x) for x in (r["session"], r.get("lang"), r.get("calls"), r.get("failed_here"), r.get("changed"), r.get("applied"),
                                                     {0: "yes", None: "-"}.get(r.get("verify"), "NO"), r["verdict"], r.get("reason", "")[:300])) + " |")
    L += ["", f"{len(rows)} sessions: " + ", ".join(f"{c} {k}" for k, c in n.most_common()) + f". Of the {n['identical'] + n['FAILED']} replayed and not excluded, {n['identical']} are identical."]
    print("\n".join(["", *L]))
    (base / "table.md").write_text("\n".join(L) + "\n", "utf-8")
    (base / "table.json").write_text(json.dumps(rows, indent=1), "utf-8")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write("\n".join(L) + "\n")
    sys.exit(0 if all(r.get("skip") or r["verdict"] in ("identical", "excluded") and r.get("verify") == 0 for r in rows) else 1)


if __name__ == "__main__":
    main()
