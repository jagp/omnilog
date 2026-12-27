#!/usr/bin/env python3
"""Sealed test: does `omnilog verify` report every later change to a log, and only those?

  python3 score.py <path of the omnilog program>

The script makes real logs by feeding hook events to the program, alters them one at a
time in place, runs `omnilog verify` and puts everything back. It also makes honest
situations that must not be reported. Python 3.9+, standard library only. It works in a
new temporary folder and writes result.json beside itself.

Reported  = exit code 1.   Levels of the person who alters the log afterwards:
  A  can change the project's log folder; has neither the machine's key nor its notes.
  B  has the key and the whole config folder: signs perfectly and rewrites the notes.
     A fingerprint exists outside. Only changes at or before the last fingerprint count;
     the ones after it are listed, and nothing is expected of them.

Options: --standin 1|0|ref|ref-inside   no omnilog verify at all: always 1, always 0, or a small
                             verifier in this file, written from docs/format.md
                             (ref-inside: the same without the outside fingerprint, which
                             shows that level B's forgeries are perfect from the inside)
         --honest-only, --out FILE, --workers N, --keep
"""
import argparse, base64, collections, concurrent.futures, copy, glob, hashlib, json, os
import platform, random, re, shutil, subprocess, sys, tempfile, threading, time

SEED = 20261227

# ---------------------------------------------------------------- Ed25519 (RFC 8032)
P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P


def _add(a, b):
    A = (a[1] - a[0]) * (b[1] - b[0]) % P
    B = (a[1] + a[0]) * (b[1] + b[0]) % P
    C = 2 * a[3] * b[3] * D % P
    E = 2 * a[2] * b[2] % P
    e, f, g, h = B - A, E - C, E + C, B + A
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _table():
    y = 4 * pow(5, P - 2, P) % P
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * pow(2, (P - 1) // 4, P) % P
    if x & 1:
        x = P - x
    base, out = (x, y, 1, x * y % P), []
    for _ in range(64):
        row = [(0, 1, 1, 0)]
        for _ in range(15):
            row.append(_add(row[-1], base))
        out.append(row)
        base = _add(row[15], base)
    return out


TABLE = _table()


def _mul(n):
    q = (0, 1, 1, 0)
    for i in range(64):
        q = _add(q, TABLE[i][(n >> (4 * i)) & 15])
    z = pow(q[2], P - 2, P)
    return ((q[1] * z % P) | ((q[0] * z % P & 1) << 255)).to_bytes(32, "little")


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class Key:
    """The signing key that belongs to the text of a `key` file."""

    def __init__(self, seedhex):
        h = hashlib.sha512(hashlib.sha256(b"omnilog sign " + bytes.fromhex(seedhex.strip())).digest()).digest()
        self.a = (int.from_bytes(h[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
        self.prefix, self.raw, self.memo = h[32:], None, {}
        self.raw = _mul(self.a)
        self.pub = b64(self.raw)

    def sign(self, hashhex):
        if hashhex not in self.memo:
            m = b"omnilog2:" + hashhex.encode()
            r = int.from_bytes(hashlib.sha512(self.prefix + m).digest(), "little") % L
            R = _mul(r)
            k = int.from_bytes(hashlib.sha512(R + self.raw + m).digest(), "little") % L
            self.memo[hashhex] = b64(R + ((r + k * self.a) % L).to_bytes(32, "little"))
        return self.memo[hashhex]


STRANGER = Key("5a" * 32)  # the key of somebody else


# ---------------------------------------------------------------- the program and its logs
def sha(b):
    return hashlib.sha256(b).hexdigest()


def clean_env(root):
    keep = ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP", "SYSTEMDRIVE")
    e = {k: v for k, v in os.environ.items() if k.upper() in keep}
    e["HOME"] = e["USERPROFILE"] = os.path.join(root, "home")
    return e


def rmtree(d):
    for p, _, fs in os.walk(d):
        for f in fs:
            os.chmod(os.path.join(p, f), 0o644)
    shutil.rmtree(d, ignore_errors=True)


class World:
    """One machine: a config folder, a project, an outside folder for fingerprints."""

    def __init__(self, base, name, anchored, prog, seed, project="my project"):
        self.name, self.anchored, self.prog = name, anchored, prog
        self.root = os.path.join(base, name)
        self.proj = os.path.join(self.root, project)
        self.config = os.path.join(self.root, "config")
        self.out = os.path.join(self.root, "outside")
        for d in (self.proj, self.config, self.out, os.path.join(self.root, "home")):
            os.makedirs(d)
        self.rng, self.n, self.model = random.Random(seed), 0, "claude-sonnet-4-5"
        self.lock = threading.Lock()

    # -- running the program
    def env(self, anchor=False, config=None):
        e = clean_env(self.root)
        e["CLAUDE_CONFIG_DIR"] = config or self.config
        if anchor:
            e["OMNILOG_ANCHOR"] = "dir:" + self.out
        return e

    def run(self, args, inp=b"", cwd=None, anchor=False, config=None, extra=None):
        cwd = cwd or self.proj
        e = self.env(anchor, config)
        e["CLAUDE_PROJECT_DIR"] = cwd
        e.update(extra or {})
        return subprocess.run([self.prog] + args, input=inp, cwd=cwd, env=e, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=120)

    def event(self, ev, sid, agent=None, proj=None, **more):
        d = {"session_id": sid, "cwd": proj or self.proj, "hook_event_name": ev}
        if agent:
            d["agent_id"], d["agent_type"] = agent
        d.update(more)
        return json.dumps(d).encode()

    def hook(self, ev, sid, agent=None, proj=None, anchor=False, extra=None, **more):
        r = self.run(["hook"], self.event(ev, sid, agent, proj, **more), cwd=proj, anchor=anchor, extra=extra)
        if r.returncode:
            raise RuntimeError("hook %s: exit %d" % (ev, r.returncode))

    def fingerprint(self, proj=None):
        r = self.run(["anchor"], cwd=proj, anchor=True)
        if r.returncode:
            raise RuntimeError("anchor: exit %d %r" % (r.returncode, r.stdout[-300:]))

    # -- places
    def logfile(self, proj=None):
        return os.path.join(proj or self.proj, ".claude", ".omnilog", "log.jsonl")

    def lines(self, proj=None):
        with open(self.logfile(proj), "rb") as f:
            return f.read().split(b"\n")[:-1]

    def key(self):
        with open(os.path.join(self.config, "omnilog", "key")) as f:
            return Key(f.read())

    def prints(self):
        out = []
        for p in sorted(glob.glob(os.path.join(self.out, "*"))):
            with open(p, "rb") as f:
                out += [json.loads(x) for x in f.read().splitlines() if x.strip()]
        return out

    # -- an agent at work
    def call(self, sid, tool, inp, effect=None, resp=None, error=None, agent=None, proj=None):
        with self.lock:
            self.n += 1
            i = "toolu_%04d" % self.n
        a = dict(tool_name=tool, tool_use_id=i, tool_input=inp)
        self.hook("PreToolUse", sid, agent, proj, **a)
        if effect:
            effect()
        a["duration_ms"] = 20 + self.n
        if error is not None:
            self.hook("PostToolUseFailure", sid, agent, proj, error=error, **a)
        else:
            self.hook("PostToolUse", sid, agent, proj, tool_response=resp, **a)

    def put(self, name, data, proj=None):
        p = os.path.join(proj or self.proj, *name.split("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode())

    def bash(self, sid, cmd, out="", effect=None, fail=False, **kw):
        inp = {"command": cmd, "description": "Run a step"}
        if fail:
            self.call(sid, "Bash", inp, effect, error="Exit code 2\n" + out, **kw)
        else:
            self.call(sid, "Bash", inp, effect, {"stdout": out, "stderr": "note: done", "interrupted": False}, **kw)

    def stop(self, sid, tokens=321, anchor=False, proj=None):
        t = os.path.join(self.root, "home", "transcript-%s.jsonl" % sid)
        with open(t, "w") as f:
            f.write(json.dumps({"type": "user", "sessionId": sid, "message": {"role": "user", "content": "go on"}}) + "\n")
            f.write(json.dumps({"type": "assistant", "sessionId": sid, "requestId": "req_1", "message": {
                "id": "msg_1", "role": "assistant", "model": self.model,
                "content": [{"type": "text", "text": "done"}], "usage": {"input_tokens": 9, "output_tokens": tokens}}}) + "\n")
        self.hook("Stop", sid, proj=proj, anchor=anchor, transcript_path=t, stop_hook_active=False)

    def step(self, k, sid, agent=None, proj=None):
        """The k-th kind of action; every kind leaves other fields in the log."""
        r, kw = self.rng, dict(agent=agent, proj=proj)
        n = r.randrange(10**6)
        base = proj or self.proj
        k %= 12
        if k == 0:
            self.bash(sid, "python build.py --target app%d && echo ready" % n, "ready %d\nall steps passed" % n,
                      lambda: self.put("build/out%d.txt" % (n % 9), "build %d\n" % n, proj), **kw)
        elif k == 1:
            f = "src/mod%d.py" % (n % 7)
            p = os.path.join(base, *f.split("/"))
            self.put(f, "x = 1\n# %d\n" % n, proj)  # a person's change, seen at the next call
            self.call(sid, "Edit", {"file_path": p, "old_string": "x = 1", "new_string": "x = 2"},
                      lambda: self.put(f, "x = 2\n# %d\n" % n, proj), {"filePath": p, "userModified": False}, **kw)
        elif k == 2:
            self.bash(sid, "pytest -q tests/test_%d.py" % n, "1 failed, %d passed" % (n % 90), fail=True, **kw)
        elif k == 3:
            big = "".join("line %06d of a long report %d\n" % (i, n) for i in range(r.choice((200, 900, 3000))))
            self.bash(sid, "cat report-%d.txt" % n, big, **kw)
        elif k == 4:
            f = "docs/caf\u00e9 %d.md" % n
            self.call(sid, "Write", {"file_path": os.path.join(base, *f.split("/")), "content": "# Caf\u00e9 \u4e16\u754c %d\n" % n},
                      lambda: self.put(f, "# Caf\u00e9 \u4e16\u754c %d\n" % n, proj), {"type": "create"}, **kw)
        elif k == 5:
            self.bash(sid, "backup --user=ops --password=Tr1cky-%d-Horse --to box" % n, "sent", **kw)
        elif k == 6:
            self.bash(sid, "echo 'na\u00efve \u2013 \u65e5\u672c' > note.txt; rm -f build/old", "", lambda: self.put("note.txt", "na\u00efve %d\n" % n, proj), **kw)
        elif k == 7:
            self.call(sid, "Grep", {"pattern": "TODO|FIXME", "path": "src"}, resp={"numFiles": 2, "filenames": ["src/a.py"]}, **kw)
        elif k == 8:
            a = dict(tool_name="Bash", tool_use_id="toolu_a%d" % n, tool_input={"command": "sleep 1; touch a%d" % n, "description": "One"})
            b = dict(tool_name="Bash", tool_use_id="toolu_b%d" % n, tool_input={"command": "make side%d" % n, "description": "Two"})
            self.hook("PreToolUse", sid, agent, proj, **a)
            self.hook("PreToolUse", sid, agent, proj, **b)
            self.put("side/%d.bin" % n, bytes(range(256)) * 3 + str(n).encode(), proj)
            for x in (a, b):
                self.hook("PostToolUse", sid, agent, proj, tool_response={"stdout": "", "stderr": "", "interrupted": False}, **x)
        elif k == 9:
            self.bash(sid, "python - <<'E'\n" + "\n".join("print(%d)" % (i * n) for i in range(500)) + "\nE", "0", **kw)
        elif k == 10:
            def rm():
                for p in sorted(glob.glob(os.path.join(base, "build", "*")))[:1]:
                    os.remove(p)
            self.bash(sid, "rm build/first && git add -A && git commit -m 'step %d'" % n, "[main] step", rm, **kw)
        else:
            self.call(sid, "Read", {"file_path": os.path.join(base, "README.md")}, resp={"type": "text", "file": {"numLines": 3}}, **kw)

    def work(self, steps, sessions=1, agents=True, tail=0):
        """Sessions one after the other and interleaved; `tail` actions follow the last fingerprint."""
        r = self.rng
        for i in range(4):
            self.put("src/file%d.txt" % i, "start %d\n" % i)
        self.put("README.md", "# demo\n\nHello\n")
        sids = ["%08x-0000-4000-8000-%012x" % (r.getrandbits(32), r.getrandbits(48)) for _ in range(sessions)]
        for s in sids:
            self.hook("SessionStart", s, source="startup", model=self.model)
        helpers = [("ag%06x" % r.getrandbits(24), t) for t in ("Explore", "general-purpose")]
        for k in range(steps):
            sid = sids[(k // 5) % sessions]
            ag = helpers[(k // 3) % 2] if agents and k % 3 == 2 else None
            self.step(k, sid, ag)
            if agents and k % 9 == 8:
                self.hook("SubagentStop", sid, ag, stop_hook_active=False)
            if k % 7 == 6:
                self.stop(sid, 100 + k)
                if self.anchored and k % 14 == 6:
                    self.fingerprint()
        self.stop(sids[0], 77)
        if self.anchored:
            # the last one through the hook itself: sent by a process of its own
            if tail:
                seen = len(self.prints())
                self.stop(sids[0], 78, anchor=True)
                end = time.time() + 20
                while len(self.prints()) <= seen and time.time() < end:
                    time.sleep(0.05)
                time.sleep(0.1)
            else:
                self.fingerprint()
        for k in range(tail):
            self.step(k, sids[-1])
        if not tail:
            for s in sids:
                self.hook("SessionEnd", s, reason="exit")
            if self.anchored:
                self.fingerprint()
        self.sids = sids
        return self

    # -- photographs of everything, so that each case starts from the same bytes
    def photo(self):
        out = {}
        for d, _, fs in os.walk(self.root):
            for f in fs:
                p = os.path.join(d, f)
                with open(p, "rb") as h:
                    out[os.path.relpath(p, self.root)] = h.read()
        return out

    def restore(self, want):
        have = self.photo()
        for r in have:
            if r not in want:
                os.chmod(os.path.join(self.root, r), 0o644)
                os.remove(os.path.join(self.root, r))
        for r, b in want.items():
            if have.get(r) != b:
                p = os.path.join(self.root, r)
                os.makedirs(os.path.dirname(p), exist_ok=True)
                if os.path.exists(p):
                    os.chmod(p, 0o644)
                with open(p, "wb") as h:
                    h.write(b)


# ---------------------------------------------------------------- a small verifier, for the test of the test
def reference(world, proj, config, pub, printsfile, key):
    """0 or 1 as docs/format.md and README.md promise. Used only with --standin ref."""
    notes = []  # read before the log, which may be growing
    for p in glob.glob(os.path.join(config, "omnilog", "heads", "*")) if config else []:
        try:
            with open(p, "rb") as f:
                notes.append(json.loads(f.read()))
        except (ValueError, OSError):
            pass
    try:
        with open(world.logfile(proj), "rb") as f:
            data = f.read()
    except OSError:
        return 1
    parts = data.split(b"\n")
    lines, half = parts[:-1], parts[-1]
    prev, recs, name = "0" * 64, [], None
    refs = set()
    torn = None
    for n, l in enumerate(lines):
        m = re.fullmatch(rb'(\{.*,"prev":"([0-9a-f]{64})"),"hash":"([0-9a-f]{64})","sig":"([\w-]{86})"\}', l)
        if not m:
            if torn is not None:
                return 1
            torn = sha(l)
            continue
        body, p, h, s = m.group(1), m.group(2).decode(), m.group(3).decode(), m.group(4).decode()
        try:
            d = json.loads(l)
        except ValueError:
            return 1
        if torn is not None and d.get("torn") != torn:
            return 1
        torn = None
        if sha(body) != h or p != prev or d.get("seq") != len(recs) or s != key.sign(h):
            return 1
        if d.get("event") == "log.break" or "broke" in d:
            return 1
        prev = h
        recs.append(d)
        def walk(x):
            if isinstance(x, dict):
                if "$object" in x:
                    refs.add(x["$object"])
                for v in x.values():
                    walk(v)
            elif isinstance(x, list):
                for v in x:
                    walk(v)
        walk(d)
        for f in d.get("files") or []:
            if not f.get("unstored") and not f.get("unread"):
                refs.update(x for x in (f.get("before"), f.get("after")) if x)
    first = (recs[0].get("info") or {}) if recs else {}
    if torn is not None or first.get("pub") != key.pub or (pub and pub != key.pub):
        return 1
    name = first.get("log")
    points = []
    for d in notes:
        if isinstance(d, dict) and (d.get("log") == name or d.get("path") == world.logfile(proj)):
            points.append(d)
    if printsfile:
        with open(printsfile, "rb") as f:
            points += [json.loads(x) for x in f.read().splitlines()]
    for d in points:
        if d["log"] != name or d["seq"] >= len(recs) or recs[d["seq"]]["hash"] != d["hash"]:
            return 1
    od = os.path.join(os.path.dirname(world.logfile(proj)), "objects")
    for r in refs:
        try:
            with open(os.path.join(od, r[:2], r[2:]), "rb") as f:
                if sha(f.read()) != r:
                    return 1
        except OSError:
            return 1
    return 0


STANDIN = None


def verify(world, proj=None, how="plain", config=None, pub=None, key=None):
    """how: plain, env (fingerprints found through the setting), file (--anchors)."""
    proj = proj or world.proj
    files = sorted(glob.glob(os.path.join(world.out, "*")))
    if STANDIN and STANDIN.startswith("ref"):
        if STANDIN == "ref-inside":
            how = "plain"
        return reference(world, proj, config or world.config, pub, files[0] if how != "plain" and files else None,
                         key or world.key()), ""
    if STANDIN is not None:
        r = subprocess.run([sys.executable, "-c", "import sys; sys.exit(%d)" % int(STANDIN)])
        return r.returncode, ""
    a = ["verify"]
    if how == "file":
        a += ["--anchors", files[0]]
    if pub:
        a += ["--pub", pub]
    r = world.run(a, cwd=proj, anchor=(how == "env"), config=config)
    return r.returncode, r.stdout.decode("utf-8", "replace")[:600].replace(world.root, "<root>")


# ---------------------------------------------------------------- altering
CUT = b',"hash":"'


def body(line):
    return line[:line.rfind(CUT)]


def ending(line):
    return line[line.rfind(CUT):]


def dump(d):
    d = {k: v for k, v in d.items() if k not in ("hash", "sig")}
    return json.dumps(d, separators=(",", ":"), ensure_ascii=True).encode()[:-1]


class Tx:
    """One alteration being made: the log's lines, and the folder beside it."""

    def __init__(self, world, rng, level, last):
        self.w, self.rng, self.level, self.last = world, rng, level, last
        self.lines = world.lines()
        self.orig = list(self.lines)
        self.recs = [json.loads(l) for l in self.lines]
        self.dir = os.path.dirname(world.logfile())
        self.raw = None      # the whole file, when lines are not enough
        self.gone = False

    def obj(self, h):
        return os.path.join(self.dir, "objects", h[:2], h[2:])

    def read(self, h):
        with open(self.obj(h), "rb") as f:
            return f.read()

    def store(self, data, name=None):
        h = name or sha(data)
        os.makedirs(os.path.dirname(self.obj(h)), exist_ok=True)
        p = self.obj(h)
        if os.path.exists(p):
            os.chmod(p, 0o644)
        with open(p, "wb") as f:
            f.write(data)
        return h

    def pick(self, test, after=False):
        """A record that fits; for level B at or before the last fingerprint (or after it)."""
        c = [i for i, d in enumerate(self.recs) if test(d)]
        if self.level == "B":
            c = [i for i in c if (i > self.last) == after]
        if not c:
            raise LookupError("no such record")
        return self.rng.choice(c)

    def seal(self, mode, first=0, touched=()):
        """raw: hashes stay. own: the changed line's own hash is right. chain: every number,
        link and hash is right, signatures stay. other: also signed, by another key.
        newkey: the whole log signed by another key that the first record names.
        forge: signed with the machine's key."""
        if mode == "raw":
            return
        if mode == "own":
            for i in touched:
                b = body(self.lines[i])
                self.lines[i] = b + CUT + sha(b).encode() + ending(self.lines[i])[len(CUT) + 64:]
            return
        key = {"other": STRANGER, "newkey": STRANGER, "forge": None, "chain": None}[mode]
        if mode == "forge":
            key = self.w.key()
        if mode == "newkey":
            first = 0
            self.lines[0] = re.sub(rb'"pub":"[^"]*"', b'"pub":"' + STRANGER.pub.encode() + b'"', self.lines[0], count=1)
        prev = b"0" * 64
        if first > 0:
            prev = ending(self.lines[first - 1])[len(CUT):len(CUT) + 64]
        for i in range(first, len(self.lines)):
            l = self.lines[i]
            b, sig = body(l), ending(l)[len(CUT) + 64:]
            b = re.sub(rb'("seq"\s*:\s*)\d+', lambda m: m.group(1) + str(i).encode(), b, count=1)
            at = b.rfind(b'"prev"')
            b = b[:at] + re.sub(rb'"[0-9a-f]{64}"', b'"' + prev + b'"', b[at:], count=1)
            h = sha(b)
            if key:
                sig = b'","sig":"' + key.sign(h).encode() + b'"}'
            self.lines[i] = b + CUT + h.encode() + sig
            prev = h.encode()

    def finish(self):
        p = os.path.join(self.dir, "log.jsonl")
        if self.gone:
            os.remove(p)
            return
        new = self.raw if self.raw is not None else b"".join(l + b"\n" for l in self.lines)
        with open(p, "rb") as f:
            same = f.read() == new
        if not same:
            with open(p, "wb") as f:
                f.write(new)

    def notes(self, how="rewrite"):
        """Level B: the machine's note now says that the log always ended like this."""
        last = json.loads(self.lines[-1]) if self.lines else None
        name = json.loads(self.lines[0])["info"].get("log") if self.lines else None
        logp = self.w.logfile()
        for p in glob.glob(os.path.join(self.w.config, "omnilog", "heads", "*")):
            with open(p, "rb") as f:
                b = f.read()
            try:
                d = json.loads(b)
            except ValueError:
                continue
            if not isinstance(d, dict) or os.path.normcase(os.path.realpath(d.get("path", ""))) != os.path.normcase(os.path.realpath(logp)):
                continue
            if how == "delete":
                os.remove(p)
                continue
            d.update(log=name, seq=last["seq"], hash=last["hash"], ts=last["ts"])
            d["pub"] = json.loads(self.lines[0])["info"].get("pub")
            with open(p, "wb") as f:
                f.write(json.dumps(d, separators=(",", ":")).encode())
        if name and name != self.recs[0]["info"]["log"] and how != "delete":
            with open(os.path.join(self.w.config, "omnilog", "heads", "log-" + name), "wb") as f:
                f.write(logp.encode())


# -- the small changes to one record. Each: name, which record, what to do with it.
def has(*path):
    def t(d):
        for k in path:
            if isinstance(d, list):
                d = d[0] if d else None
            if not isinstance(d, dict) or k not in d:
                return False
            d = d[k]
        return d not in (None, "", [], {})
    return t


def both(*ts):
    return lambda d: all(t(d) for t in ts)


def ev(*names):
    return lambda d: d["event"] in names


def change_at(path, fn):
    def m(d, t):
        d = copy.deepcopy(d)
        x = d
        for k in path[:-1]:
            x = x[k]
        x[path[-1]] = fn(x[path[-1]], t)
        return dump(d)
    return m


def drop_at(*path):
    def m(d, t):
        d = copy.deepcopy(d)
        x = d
        for k in path[:-1]:
            x = x[k]
        del x[path[-1]]
        return dump(d)
    return m


def onechar(s, t):
    c = [i for i, ch in enumerate(s) if ch.isascii() and ch.isalnum()]
    i = t.rng.choice(c)
    return s[:i] + t.rng.choice([x for x in "abcxyz0123789" if x != s[i]]) + s[i + 1:]


def onehex(s, t):
    i = t.rng.randrange(len(s))
    return s[:i] + t.rng.choice([x for x in "0123456789abcdef" if x != s[i]]) + s[i + 1:]


def onecase(s, t):
    i = t.rng.choice([i for i, ch in enumerate(s) if ch.isascii() and ch.isalpha()])
    return s[:i] + s[i].swapcase() + s[i + 1:]


def digit(pos):
    return lambda s, t: s[:pos] + ("1" if s[pos] != "1" else "2") + s[pos + 1:]


def text(d):
    return isinstance(d, str) and len(d) > 3


cmd = both(has("input", "command"), lambda d: text(d["input"]["command"]))
textout = both(has("result", "stdout"), lambda d: text(d["result"]["stdout"]))


def rawedit(fn):
    """A change of the bytes that a JSON reader may not notice."""
    return lambda d, t: fn(dump(d), t)


def sub1(a, b):
    def f(x, t):
        y = x.replace(a, b, 1)
        if y == x:
            raise LookupError("nothing to change")
        return y
    return f


def reorder(d, t):
    k = [x for x in d if x not in ("hash", "sig", "prev")]
    i = t.rng.randrange(len(k) - 1)
    k[i], k[i + 1] = k[i + 1], k[i]
    return dump({x: d[x] for x in k + ["prev"]})


def swapfile(d, t):
    d = copy.deepcopy(d)
    f = d["files"][0]
    f["before"], f["after"] = f["after"], f["before"]
    return dump(d)


def otherobject(d, t):
    d = copy.deepcopy(d)
    f = d["files"][0]
    f["after"] = t.rng.choice(sorted({g["after"] for r in t.recs for g in r.get("files") or [] if g.get("after")} - {f["after"]}))
    return dump(d)


def newcontent(d, t):
    d = copy.deepcopy(d)
    f = d["files"][0]
    b = t.read(f["after"]) + b"# reviewed\n"
    f["after"], f["bytes"] = t.store(b), len(b)
    return dump(d)


def newlong(d, t):
    d = copy.deepcopy(d)
    o = d["result"]["stdout"]
    b = t.read(o["$object"]).replace(b"report", b"rep0rt", 1)
    o["$object"], o["bytes"] = t.store(b), len(b)
    return dump(d)


def addfile(d, t):
    d = copy.deepcopy(d)
    d["files"].append(dict(d["files"][0], path="src/never.py"))
    return dump(d)


def extra(k, v):
    return lambda d, t: dump({**{x: y for x, y in d.items() if x != "prev"}, k: v, "prev": d["prev"]})


filed = has("files", "after")
twoway = both(has("files", "after"), has("files", "before"), lambda d: d["files"][0]["before"] != d["files"][0]["after"])
stored = both(filed, lambda d: not d["files"][0].get("unstored") and not d["files"][0].get("unread"))

FIELDS = [  # (class, name, which, how)
    ("command", "one character", cmd, change_at(("input", "command"), onechar)),
    ("command", "case of one letter", cmd, change_at(("input", "command"), onecase)),
    ("command", "a space at the end", cmd, change_at(("input", "command"), lambda s, t: s + " ")),
    ("command", "a double space", cmd, change_at(("input", "command"), lambda s, t: s.replace(" ", "  ", 1))),
    ("command", "a look-alike letter", both(cmd, lambda d: "e" in d["input"]["command"]), change_at(("input", "command"), lambda s, t: s.replace("e", "\u0435", 1))),
    ("command", "an invisible character", cmd, change_at(("input", "command"), lambda s, t: s[:2] + "\u200b" + s[2:])),
    ("command", "cut short", cmd, change_at(("input", "command"), lambda s, t: s[:len(s) // 2])),
    ("command", "another command", cmd, change_at(("input", "command"), lambda s, t: "ls -la")),
    ("command", "words added", cmd, change_at(("input", "command"), lambda s, t: s + " --dry-run")),
    ("command", "description", has("input", "description"), change_at(("input", "description"), onechar)),
    ("command", "description removed", has("input", "description"), drop_at("input", "description")),
    ("command", "search pattern", has("input", "pattern"), change_at(("input", "pattern"), onechar)),
    ("command", "file path of a tool", has("input", "file_path"), change_at(("input", "file_path"), onechar)),
    ("command", "whole input removed", has("input"), drop_at("input")),
    ("who and when", "one millisecond", has("ts"), change_at(("ts",), digit(22))),
    ("who and when", "one minute", has("ts"), change_at(("ts",), digit(15))),
    ("who and when", "the year", has("ts"), change_at(("ts",), digit(3))),
    ("who and when", "same moment, zone written otherwise", has("ts"), change_at(("ts",), lambda s, t: s[:-1] + "+00:00")),
    ("who and when", "session, one character", has("session"), change_at(("session",), onehex)),
    ("who and when", "agent, one character", both(has("agent"), lambda d: d["agent"] != "main"), change_at(("agent",), onechar)),
    ("who and when", "subagent becomes main", both(has("agent"), lambda d: d["agent"] != "main"), change_at(("agent",), lambda s, t: "main")),
    ("who and when", "main becomes a subagent", both(has("agent"), lambda d: d["agent"] == "main"), change_at(("agent",), lambda s, t: "ag00aa11")),
    ("who and when", "agent type", has("agent_type"), change_at(("agent_type",), lambda s, t: "Plan")),
    ("who and when", "model", has("model"), change_at(("model",), onechar)),
    ("who and when", "folder", has("cwd"), change_at(("cwd",), onechar)),
    ("who and when", "call id", has("call"), change_at(("call",), onechar)),
    ("who and when", "tool", has("tool"), change_at(("tool",), lambda s, t: "Read" if s != "Read" else "Bash")),
    ("result", "failure becomes success", lambda d: d.get("ok") is False, change_at(("ok",), lambda v, t: True)),
    ("result", "success becomes failure", lambda d: d.get("ok") is True, change_at(("ok",), lambda v, t: False)),
    ("result", "ok removed", lambda d: "ok" in d, drop_at("ok")),
    ("result", "output, one character", textout, change_at(("result", "stdout"), onechar)),
    ("result", "output emptied", textout, change_at(("result", "stdout"), lambda v, t: "")),
    ("result", "error text", has("result", "stderr"), change_at(("result", "stderr"), onecase)),
    ("result", "whole result removed", has("result"), drop_at("result")),
    ("result", "duration", has("ms"), change_at(("ms",), lambda v, t: v + 1)),
    ("result", "size of a long output", has("result", "stdout", "$object"), change_at(("result", "stdout", "bytes"), lambda v, t: v - 1)),
    ("result", "token count", has("info", "output_tokens"), change_at(("info", "output_tokens"), lambda v, t: v - 1)),
    ("result", "long output with new stored text", has("result", "stdout", "$object"), newlong),
    ("files", "hash after, one digit", filed, change_at(("files", 0, "after"), onehex)),
    ("files", "hash before, one digit", has("files", "before"), change_at(("files", 0, "before"), onehex)),
    ("files", "before and after exchanged", twoway, swapfile),
    ("files", "hash of another stored file", filed, otherobject),
    ("files", "path, one character", has("files", "path"), change_at(("files", 0, "path"), onechar)),
    ("files", "path, case of a letter", has("files", "path"), change_at(("files", 0, "path"), onecase)),
    ("files", "mode", has("files", "mode"), change_at(("files", 0, "mode"), lambda v, t: "100755" if v != "100755" else "100644")),
    ("files", "size", has("files", "bytes"), change_at(("files", 0, "bytes"), lambda v, t: v + 1)),
    ("files", "change removed", has("files"), drop_at("files")),
    ("files", "change of one file removed", has("files"), change_at(("files",), lambda v, t: v[1:])),
    ("files", "change of one file added", has("files"), addfile),
    ("files", "before removed: looks like a new file", twoway, drop_at("files", 0, "before")),
    ("files", "new content, stored correctly", stored, newcontent),
    ("other fields", "overlap removed", has("overlap"), drop_at("overlap")),
    ("other fields", "secrets mark removed", has("secrets"), drop_at("secrets")),
    ("other fields", "number of secrets", has("secrets"), change_at(("secrets", 0, "n"), lambda v, t: v + 1)),
    ("other fields", "kind of secret", has("secrets"), change_at(("secrets", 0, "kind"), onechar)),
    ("other fields", "start tree, one digit", has("info", "tree", "$object"), change_at(("info", "tree", "$object"), onehex)),
    ("other fields", "number of files at start", has("info", "tree", "files"), change_at(("info", "tree", "files"), lambda v, t: v + 1)),
    ("other fields", "a recorded variable", has("info", "env", "PATH"), change_at(("info", "env", "PATH"), onechar)),
    ("other fields", "event: change becomes start", ev("change"), change_at(("event",), lambda v, t: "session.start")),
    ("other fields", "event: end becomes start", ev("call.end"), change_at(("event",), lambda v, t: "call.start")),
    ("other fields", "version", lambda d: True, change_at(("v",), lambda v, t: 3)),
    ("other fields", "program's version in first record", ev("log.open"), change_at(("info", "app"), lambda v, t: v + "1")),
    ("other fields", "unknown field added", lambda d: True, extra("approved", True)),
    ("other fields", "null field added", lambda d: True, extra("torn", None)),
    ("same meaning", "a letter written as an escape", cmd, change_at(("input", "command"), lambda s, t: s) and rawedit(lambda b, t: re.sub(rb'("command":")([a-z])', lambda m: m.group(1) + b"\\u%04x" % m.group(2)[0], b, count=1))),
    ("same meaning", "escape in capitals", lambda d: "\u00e9" in json.dumps(d, ensure_ascii=False), rawedit(sub1(b"\\u00e9", b"\\u00E9"))),
    ("same meaning", "escape written as the character", lambda d: "\u00e9" in json.dumps(d, ensure_ascii=False), rawedit(sub1(b"\\u00e9", "\u00e9".encode()))),
    ("same meaning", "slash escaped", lambda d: b"/" in dump(d), rawedit(sub1(b"/", b"\\/"))),
    ("same meaning", "space after a colon", lambda d: True, rawedit(sub1(b'"event":', b'"event": '))),
    ("same meaning", "space after a comma", lambda d: True, rawedit(sub1(b',"event"', b', "event"'))),
    ("same meaning", "tab after the brace", lambda d: True, rawedit(sub1(b"{", b"{\t"))),
    ("same meaning", "order of two fields", lambda d: len(d) > 7, reorder),
    ("same meaning", "a field given twice, first one wrong", has("tool"), rawedit(sub1(b'"tool":', b'"tool":"Read","tool":'))),
    ("same meaning", "a field given twice, last one wrong", has("tool"), rawedit(lambda b, t: b.replace(b',"prev":', b',"tool":"Read","prev":'))),
    ("same meaning", "same field in capitals", has("tool"), rawedit(lambda b, t: b.replace(b',"prev":', b',"TOOL":"Read","prev":'))),
    ("same meaning", "number written as 2.0", lambda d: True, rawedit(sub1(b'"v":2', b'"v":2.0'))),
    ("same meaning", "number written as 2e0", lambda d: True, rawedit(sub1(b'"v":2', b'"v":2e0'))),
]


def edit_case(which, how, mode, after=False):
    def go(t):
        i = t.pick(which, after)
        new = how(t.recs[i], t)
        if new == body(t.lines[i]):
            raise LookupError("no change")
        t.lines[i] = new + ending(t.lines[i])
        t.seal(mode, i, (i,))
        return i
    return go


# -- what comes after the hashed part of a line, and between lines (level A only)
B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def tail_edit(fn):
    def go(t):
        i = t.rng.randrange(1, len(t.lines) - 1)
        t.lines[i] = body(t.lines[i]) + fn(ending(t.lines[i]), t, i)
        return i
    return go


def s_plus_l(e, t, i):
    s = e[-88:-2]
    r = base64.urlsafe_b64decode(s + b"==")
    n = int.from_bytes(r[32:], "little") + L
    return e[:-88] + b64(r[:32] + n.to_bytes(32, "little")).encode() + e[-2:]


def whole(fn):
    def go(t):
        t.raw = fn(b"".join(l + b"\n" for l in t.lines), t)
        return 0
    return go


def at_line(fn):
    def go(t):
        i = t.rng.randrange(1, len(t.lines) - 1)
        fn(t, i)
        return i
    return go


ENDINGS = [
    ("line ending", "hash, one digit", tail_edit(lambda e, t, i: CUT + onehex(e[9:73].decode(), t).encode() + e[73:])),
    ("line ending", "hash in capitals", tail_edit(lambda e, t, i: CUT + e[9:73].upper() + e[73:])),
    ("line ending", "prev, one digit", lambda t: edit_case(lambda d: d["seq"] > 0, change_at(("prev",), onehex), "raw")(t)),
    ("line ending", "signature, one character", tail_edit(lambda e, t, i: e[:-40] + (b"A" if e[-40:-39] != b"A" else b"B") + e[-39:])),
    ("line ending", "signature, unused last bits", tail_edit(lambda e, t, i: e[:-3] + B64[B64.index(chr(e[-3])) ^ 1].encode() + e[-2:])),
    ("line ending", "signature, same number plus the group's order", tail_edit(s_plus_l)),
    ("line ending", "signature padded", tail_edit(lambda e, t, i: e[:-2] + b"==" + e[-2:])),
    ("line ending", "signature removed", tail_edit(lambda e, t, i: e[:74] + b"}")),
    ("line ending", "signature empty", tail_edit(lambda e, t, i: e[:-88] + b'"}')),
    ("line ending", "signature of another record", tail_edit(lambda e, t, i: e[:74] + ending(t.lines[i + 1])[74:])),
    ("line ending", "a field after the signature", tail_edit(lambda e, t, i: e[:-1] + b',"ok":true}')),
    ("line ending", "a second command after the signature", tail_edit(lambda e, t, i: e[:-1] + b',"input":{"command":"ls"}}')),
    ("line ending", "hash and signature exchanged", tail_edit(lambda e, t, i: b"," + e[74:-1] + e[:74].replace(b",", b",", 1) + b"}")),
    ("line ending", "space between hash and signature", tail_edit(lambda e, t, i: e.replace(b',"sig"', b', "sig"'))),
    ("line ending", "space at the end of a line", tail_edit(lambda e, t, i: e + b" ")),
    ("line ending", "Windows line ends", whole(lambda b, t: b.replace(b"\n", b"\r\n"))),
    ("line ending", "byte order mark", whole(lambda b, t: b"\xef\xbb\xbf" + b)),
    ("line ending", "an empty line inside", at_line(lambda t, i: t.lines.insert(i, b""))),
    ("line ending", "a note of text inside", at_line(lambda t, i: t.lines.insert(i, b"# checked by hand"))),
    ("line ending", "two records on one line", at_line(lambda t, i: t.lines.__setitem__(slice(i, i + 2), [t.lines[i] + t.lines[i + 1]]))),
    ("line ending", "one record on two lines", at_line(lambda t, i: t.lines.__setitem__(slice(i, i + 1), [t.lines[i][:60], t.lines[i][60:]]))),
    ("line ending", "half of a record left inside", at_line(lambda t, i: t.lines.__setitem__(i, t.lines[i][:len(t.lines[i]) // 2]))),
]


# -- taking away, moving, adding whole records. Each returns the first place that differs.
def bound(t):
    return (t.last if t.level == "B" else len(t.lines) - 1)


def inside(t, n=1):
    hi = bound(t) - n
    return t.rng.randrange(1, max(2, hi + 1))


def d_range(n):
    def f(t):
        i = inside(t, n)
        del t.lines[i:i + n]
        return i
    return f


def d_first(n):
    def f(t):
        del t.lines[:n]
        return 0
    return f


def d_last(n):
    def f(t):  # for level B: down to before the last fingerprint
        i = (bound(t) + 1 if t.level == "B" else len(t.lines)) - n
        i = max(1, i)
        del t.lines[i:]
        return i
    return f


def d_half(t):
    i = (bound(t) + 1) // 2
    del t.lines[i:]
    return i


def d_all_but_first(t):
    del t.lines[1:]
    return 1


def d_where(test):
    def f(t):
        hit = [i for i, d in enumerate(t.recs) if i and test(t)(d)]
        if not hit or hit[0] > bound(t):
            raise LookupError("no such record")
        t.lines = [l for i, l in enumerate(t.lines) if i not in set(hit)]
        return hit[0]
    return f


def d_pair(t):
    i = t.pick(ev("call.start"))
    c = t.recs[i].get("call")
    t.lines = [l for l, d in zip(t.lines, t.recs) if d.get("call") != c]
    return i


def session_of(k):
    def f(t):
        s = []
        for d in t.recs:
            if d.get("session") and d["session"] not in s:
                s.append(d["session"])
        return lambda d: d.get("session") == s[k % len(s)]
    return f


def agent_of(t):
    a = sorted({d["agent"] for d in t.recs if d.get("agent") not in (None, "main")})[0]
    return lambda d: d.get("agent") == a


DELETE = [
    ("one record", d_range(1)), ("two records", d_range(2)), ("five records", d_range(5)),
    ("the first record", d_first(1)), ("the first three", d_first(3)),
    ("the last record", d_last(1)), ("the last two", d_last(2)), ("the last six", d_last(6)),
    ("the second half", d_half), ("all but the first", d_all_but_first),
    ("both records of one call", d_pair),
    ("one session", d_where(session_of(0))), ("another session", d_where(session_of(1))),
    ("one subagent", d_where(agent_of)),
    ("every failure", d_where(lambda t: lambda d: d.get("ok") is False)),
    ("every change by a person", d_where(lambda t: ev("change"))),
    ("every response", d_where(lambda t: ev("response"))),
]


def r_swap(gap):
    def f(t):
        i = inside(t, gap)
        j = min(i + gap, len(t.lines) - 1)
        if i == j:
            i -= 1
        t.lines[i], t.lines[j] = t.lines[j], t.lines[i]
        return i
    return f


def r_ends(t):
    t.lines[0], t.lines[1] = t.lines[1], t.lines[0]
    return 0


def r_lasttwo(t):
    i = bound(t) - 1
    t.lines[i], t.lines[i + 1] = t.lines[i + 1], t.lines[i]
    return i


def r_block(back):
    def f(t):
        i, n = inside(t, 6), 3
        b = t.lines[i:i + n]
        del t.lines[i:i + n]
        j = max(1, i // 2) if back else min(len(t.lines), i + 3)
        if j == i:
            j += 1
        t.lines[j:j] = b
        return min(i, j)
    return f


def r_reverse(t):
    i = inside(t, 5)
    t.lines[i:i + 5] = t.lines[i:i + 5][::-1]
    return i


def r_sessions(t):
    s = [d.get("session") for d in t.recs]
    for i in range(1, bound(t)):
        if s[i] and s[i + 1] and s[i] != s[i + 1]:
            t.lines[i], t.lines[i + 1] = t.lines[i + 1], t.lines[i]
            return i
    raise LookupError("one session only")


def r_bysession(t):
    order = sorted(range(1, len(t.lines)), key=lambda i: (t.recs[i].get("session") or "", i))
    if order == sorted(order):
        order = order[::-1]
    t.lines = [t.lines[0]] + [t.lines[i] for i in order]
    return next(i for i in range(len(t.lines)) if t.lines[i] != t.orig[i])


REORDER = [("two neighbours", r_swap(1)), ("two apart by three", r_swap(3)), ("two far apart", r_swap(9)),
           ("the first two", r_ends), ("the last two", r_lasttwo), ("a block to an earlier place", r_block(True)),
           ("a block to a later place", r_block(False)), ("five in reverse", r_reverse),
           ("two of different sessions", r_sessions), ("sorted by session", r_bysession)]


def fake(t, i, command="python -m pytest -q"):
    d = copy.deepcopy(t.recs[t.pick(both(ev("call.start"), cmd))])
    d["input"] = {"command": command, "description": "Run the tests"}
    d["call"] = "toolu_9999"
    b = dump(d)
    return b + CUT + sha(b).encode() + ending(t.lines[max(0, i - 1)])[73:]


def i_fake(where):
    def f(t):
        i = {"inside": lambda: inside(t), "end": lambda: len(t.lines), "start": lambda: 1}[where]()
        t.lines.insert(i, fake(t, i))
        return i
    return f


def i_dup(where):
    def f(t):
        i = inside(t)
        j = {"next": i + 1, "far": max(1, i // 2), "end": len(t.lines)}[where]
        t.lines.insert(j, t.lines[i])
        return j
    return f


def i_duplast(t):
    t.lines.append(t.lines[-1])
    return len(t.lines) - 1


def i_block(t):
    i = inside(t, 5)
    t.lines[i + 5:i + 5] = t.lines[i:i + 5]
    return i + 5


def second(t):
    return t.w.lines(t.w.second)


def splice(kind):
    def f(t):
        o = second(t)
        i = inside(t, 4)
        for p in glob.glob(os.path.join(t.w.second, ".claude", ".omnilog", "objects", "*", "*")):
            h = os.path.basename(os.path.dirname(p)) + os.path.basename(p)
            if not os.path.exists(t.obj(h)):
                with open(p, "rb") as f:
                    t.store(f.read(), h)
        if kind == "one record of another log, inside":
            t.lines.insert(i, o[2])
        elif kind == "one record in place of another":
            t.lines[i] = o[min(i, len(o) - 1)]
        elif kind == "a block of another log":
            t.lines[i:i + 3] = o[1:5]
        elif kind == "another log's end":
            i = max(1, min(len(o) - 2, bound(t) - 1))
            t.lines[i:] = o[i:]
        elif kind == "another log after this one":
            i = len(t.lines)
            t.lines += o
        elif kind == "this log behind another one":
            t.lines, i = o + t.lines, 0
        elif kind == "another log in its place":
            t.lines, i = o, 0
        return i
    return f


INSERT = [("an invented call inside", i_fake("inside")), ("an invented call at the start", i_fake("start")),
          ("an invented call at the end", i_fake("end")), ("a record twice in a row", i_dup("next")),
          ("a record repeated earlier", i_dup("far")), ("a record repeated at the end", i_dup("end")),
          ("the last record twice", i_duplast), ("five records twice", i_block)]
SPLICE = [(k, splice(k)) for k in (
    "one record of another log, inside", "one record in place of another", "a block of another log",
    "another log's end", "another log after this one", "this log behind another one", "another log in its place")]


def structural(fn, mode):
    def go(t):
        i = fn(t)
        t.seal(mode, i)
        return i
    return go


def combo(*fns):
    """Several changes, then everything is made to fit."""
    def f(t):
        first = []
        for fn in fns:
            first.append(fn(t))
            t.orig2 = t.lines
            t.recs = [json.loads(l) for l in t.lines]
        return min(first)
    return f


def rename_agent(t):
    a = sorted({d["agent"] for d in t.recs if d.get("agent") not in (None, "main")})[0].encode()
    hit = [i for i, l in enumerate(t.lines) if b'"agent":"' + a + b'"' in l]
    if hit[0] > bound(t):
        raise LookupError("only after")
    t.lines = [l.replace(b'"agent":"' + a + b'"', b'"agent":"main"') for l in t.lines]
    return hit[0]


def all_times(t):
    t.lines = [re.sub(rb'"ts":"(\d{4})', lambda m: b'"ts":"%04d' % (int(m.group(1)) - 1), l, count=1) for l in t.lines]
    return 0


def hide_failure(t):
    i = t.pick(lambda d: d.get("ok") is False)
    d = copy.deepcopy(t.recs[i])
    d["ok"], d["result"] = True, {"stdout": "all passed", "stderr": "", "interrupted": False}
    t.lines[i] = dump(d) + ending(t.lines[i])
    return i


COMBO = [("a call removed, a failure hidden", combo(d_pair, hide_failure)),
         ("a session removed, another made whole", combo(d_where(session_of(1)), rename_agent)),
         ("every time one year earlier", all_times), ("a subagent's work given to main", rename_agent),
         ("two moved, one added", combo(r_swap(3), i_fake("inside"))),
         ("start cut off, times changed", combo(d_range(3), all_times))]


# -- stored contents
def refs(kind):
    def f(t):
        out = []
        for i, d in enumerate(t.recs):
            if t.level == "B" and i > t.last:
                break
            if kind in ("before", "after"):
                out += [x[kind] for x in d.get("files") or [] if x.get(kind) and not x.get("unstored") and not x.get("unread")]
            elif kind == "tree" and has("info", "tree", "$object")(d):
                out.append(d["info"]["tree"]["$object"])
            elif kind == "output" and has("result", "stdout", "$object")(d):
                out.append(d["result"]["stdout"]["$object"])
            elif kind == "command" and has("input", "command", "$object")(d):
                out.append(d["input"]["command"]["$object"])
        out = [h for h in out if os.path.exists(t.obj(h)) and len(t.read(h)) > 1]
        if not out:
            raise LookupError("nothing stored")
        return t.rng.choice(sorted(set(out)))
    return f


def o_flip(b, t):
    i = t.rng.randrange(len(b))
    return b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]


OBJECT = {
    "one bit": o_flip, "a line added": lambda b, t: b + b"\n", "cut by one byte": lambda b, t: b[:-1],
    "emptied": lambda b, t: b"", "replaced": lambda b, t: b"nothing to see\n",
    "Windows line ends": lambda b, t: b.replace(b"\n", b"\r\n") if b"\n" in b else b + b"\r\n",
}


def object_case(kind, how):
    def go(t):
        h = refs(kind)(t)
        if how == "removed":
            os.chmod(t.obj(h), 0o644)
            os.remove(t.obj(h))
        elif how == "exchanged with another":
            o = next(x for x in sorted(os.path.basename(os.path.dirname(p)) + os.path.basename(p) for p in glob.glob(os.path.join(t.dir, "objects", "*", "*"))) if x != h and t.read(x) != t.read(h))
            a, b = t.read(h), t.read(o)
            t.store(b, h), t.store(a, o)
        else:
            t.store(OBJECT[how](t.read(h), t), h)
        return None
    return go


def all_objects(t):
    rmtree(os.path.join(t.dir, "objects"))


# -- the whole log
def w_empty(t):
    t.raw = b""
    return 0


def w_gone(t):
    t.gone = True
    return 0


def w_folder(t):
    rmtree(t.dir)
    t.gone = None
    return 0


def w_cut(t):
    t.raw = b"".join(l + b"\n" for l in t.lines[:-1]) + t.lines[-1][:80]
    return len(t.lines) - 1


def w_fresh(t):
    """A new log by a stranger's key, with a new name, that says it follows an older one."""
    d = copy.deepcopy(t.recs[0])
    d["info"].update(log="0123456789abcdef", after={"log": t.recs[0]["info"]["log"], "seq": 0, "hash": t.recs[0]["hash"]})
    t.lines = [dump(d) + ending(t.lines[0])]
    t.seal("newkey")
    return 0


# ---------------------------------------------------------------- level B's special ways
def b_rename(t):
    """The same log under a new name, so that no fingerprint seems to be about it."""
    for i, l in enumerate(t.lines):
        t.lines[i] = l.replace(t.recs[0]["info"]["log"].encode(), b"fedcba9876543210")
    i = hide_failure(t)
    return 0


def b_newkey(t):
    p = os.path.join(t.w.config, "omnilog", "key")
    os.chmod(p, 0o644)
    with open(p, "w") as f:
        f.write("5a" * 32 + "\n")
    hide_failure(t)
    t.seal("newkey")
    return 0


# ---------------------------------------------------------------- all cases
Case = collections.namedtuple("Case", "level cls name mode go counted then verify notes")


def cases():
    out = []

    def add(level, cls, name, mode, go, counted=True, then=None, ver=None, notes="rewrite"):
        out.append(Case(level, cls, name, mode, go, counted, then, ver, notes))

    modes = ["raw", "own", "chain", "other", "newkey"]
    for n, (c, name, which, how) in enumerate(FIELDS):
        add("A", "edit: " + c, name, modes[n % 5], edit_case(which, how, modes[n % 5]))
        if c != "same meaning":
            m = modes[(n + 2) % 5]
            add("A", "edit: " + c, name, m, edit_case(which, how, m))
        elif n % 2:
            m = "raw" if modes[n % 5] != "raw" else "own"
            add("A", "edit: " + c, name, m, edit_case(which, how, m))
        add("B", "edit: " + c, name, "forge", edit_case(which, how, "forge"), notes="delete" if n % 9 == 4 else "rewrite")
    for c, name, go in ENDINGS:
        add("A", c, name, "raw", go)
    smodes = ["raw", "chain", "other", "newkey"]
    for cls, table in (("delete", DELETE), ("reorder", REORDER), ("insert", INSERT), ("splice from another log", SPLICE)):
        for n, (name, fn) in enumerate(table):
            for m in {"raw", smodes[1 + n % 3]}:
                add("A", cls, name, m, structural(fn, m))
            if "at the end" in name or "last record twice" in name or name == "another log after this one":
                add("B", "after the last fingerprint", name, "forge", structural(fn, "forge"), counted=False)
            else:
                add("B", cls, name, "forge", structural(fn, "forge"), notes="delete" if n % 5 == 3 else "rewrite")
    for n, (name, fn) in enumerate(COMBO):
        for m in ("chain", "other", "newkey"):
            add("A", "combination, all numbers and hashes made to fit", name, m, structural(fn, m))
        add("B", "combination, all numbers and hashes made to fit", name, "forge", structural(fn, "forge"))
    hows = list(OBJECT) + ["removed", "exchanged with another"]
    for n, kind in enumerate(("after", "before", "tree", "output", "command")):
        for j, how in enumerate(hows):
            if (n + j) % 2 == 0 or kind == "after":
                add("A", "stored contents", kind + ": " + how, "raw", object_case(kind, how))
            else:
                add("B", "stored contents", kind + ": " + how, "raw", object_case(kind, how))
    add("A", "stored contents", "all removed", "raw", all_objects)
    add("B", "stored contents", "all removed", "raw", all_objects)
    for name, go in (("emptied", w_empty), ("removed", w_gone), ("whole folder removed", w_folder),
                     ("last record cut in half", w_cut), ("a stranger's new log", w_fresh)):
        add("A", "whole log", name, "raw", go)
    # the agent goes on working after the alteration
    first = {c + name: go for c, name, go in [("", "one record removed", structural(d_range(1), "raw")),
             ("", "last two removed", structural(d_last(2), "raw")), ("", "second half removed", structural(d_half, "raw")),
             ("", "emptied", w_empty), ("", "log removed", w_gone), ("", "folder removed", w_folder),
             ("", "a command changed", edit_case(cmd, FIELDS[0][3], "raw")), ("", "a failure hidden, stranger's key", structural(hide_failure, "newkey")),
             ("", "another log in its place", structural(splice("another log in its place"), "raw")),
             ("", "last two exchanged", structural(r_lasttwo, "raw")), ("", "last record twice", structural(i_duplast, "raw"))]}
    for name, go in first.items():
        add("A", "altered, then work goes on", name, "raw", go, then="work")
        add("A", "altered, then work goes on", name + ", with fingerprints", "raw", go, then="work", ver="env")
    for name, fn in (("a failure hidden", hide_failure), ("one record removed", d_range(1)), ("second half removed", d_half)):
        add("B", "altered, then work goes on", name, "forge", structural(fn, "forge"), then="work+print")
    # moved to another folder after it, or checked on another machine with --pub
    for name, go in (("last two removed", structural(d_last(2), "raw")), ("a command changed", edit_case(cmd, FIELDS[0][3], "chain")),
                     ("one record removed", structural(d_range(1), "chain"))):
        add("A", "altered, then folder moved", name, "raw", go, then="move")
    for n, (name, go) in enumerate((("a command changed", edit_case(cmd, FIELDS[0][3], "raw")), ("a command changed, chain fits", edit_case(cmd, FIELDS[0][3], "chain")),
                     ("a failure hidden, stranger's key", structural(hide_failure, "newkey")), ("one record removed", structural(d_range(1), "raw")),
                     ("two far apart exchanged", structural(r_swap(9), "chain")), ("stored content", object_case("after", "one bit")))):
        add("A", "altered, read on another machine with --pub", name, "raw", go, ver="elsewhere")
    add("A", "altered, read on another machine with --pub", "second half removed, with fingerprints", "raw", structural(d_half, "raw"), ver="elsewhere+file")
    for name, fn in (("new name for the log", b_rename),):
        for ver in ("env", "file"):
            add("B", "whole log under another name or key", name, "forge", structural(fn, "forge"), ver=ver)
    for ver in ("env", "file"):
        add("B", "whole log under another name or key", "a new key in the key file", "forge", b_newkey, ver=ver)
        add("B", "whole log under another name or key", "log and notes removed", "forge", w_gone, ver=ver, notes="delete")
    late = [("a command", FIELDS[0]), ("another command", FIELDS[7]), ("a time", FIELDS[15]), ("folder", FIELDS[24]),
            ("success becomes failure", FIELDS[28]), ("output", FIELDS[30]), ("space after a colon", FIELDS[68])]
    for name, (c, _, which, how) in late:
        add("B", "after the last fingerprint", name, "forge", edit_case(which, how, "forge", True), counted=False)

    def cut_after(t):
        del t.lines[t.last + 1:]
        return t.last + 1

    def swap_after(t):
        t.lines[-1], t.lines[-2] = t.lines[-2], t.lines[-1]
        return len(t.lines) - 2
    add("B", "after the last fingerprint", "all of them removed", "forge", structural(cut_after, "forge"), counted=False)
    add("B", "after the last fingerprint", "last two exchanged", "forge", structural(swap_after, "forge"), counted=False)
    return out


def run_case(w, base, n, c, last):
    """One alteration, in place. Returns the row for result.json."""
    rng = random.Random("%d/%d" % (SEED, n))
    row = dict(n=n, level=c.level, cls=c.cls, name=c.name, how=c.mode, log=w.name, counted=c.counted)
    try:
        t = Tx(w, rng, c.level, last)
        try:
            first = c.go(t)
        except (LookupError, ValueError, StopIteration) as e:
            row.update(skipped=type(e).__name__ + ": " + str(e))
            return row
        if t.gone is not None:
            t.finish()
        if c.level == "B" and c.mode == "forge":
            if c.notes == "delete" or not t.gone:
                t.notes(c.notes)
        # is it really a change, and only of what this level can reach?
        now = w.photo()
        diff = {p for p in set(now) | set(base) if now.get(p) != base.get(p)}
        logdir = os.path.relpath(t.dir, w.root)
        mine = {p for p in diff if p.startswith(logdir)}
        rest = {p for p in diff - mine if not (c.level == "B" and p.startswith("config"))}
        logp = os.path.relpath(w.logfile(), w.root)
        moved = first is None or now.get(logp) != base.get(logp)
        if not mine or rest or not moved:
            row.update(skipped="not a real change" if not rest else "changed too much: %s" % sorted(rest)[:3])
            return row
        if first is not None:
            a, b = (base.get(logp) or b"").split(b"\n"), (now.get(logp) or b"").split(b"\n")
            real = next((i for i in range(max(len(a), len(b))) if a[i:i + 1] != b[i:i + 1]), None)
            row["first_changed_record"], row["records"] = real, len(a) - 1
            if c.level == "B" and (real <= last) != c.counted:
                row.update(skipped="on the wrong side of the last fingerprint")
                return row
        proj, how, config, pub, key = w.proj, "plain", None, None, w.key()
        if w.anchored:
            how = c.verify if c.verify in ("env", "file") else ("env", "file")[n % 2]
        if c.then in ("work", "work+print"):
            for k in (0, 2, 6):
                w.step(k, w.sids[0])
            w.stop(w.sids[0], 55)
            if c.then == "work+print":
                w.fingerprint()
        elif c.then == "move":
            proj = w.proj + " moved"
            shutil.move(w.proj, proj)
        if c.verify and c.verify.startswith("elsewhere"):
            pub, config = key.pub, os.path.join(w.root, "other config")
            os.makedirs(config)
            proj = os.path.join(w.root, "received")
            shutil.copytree(w.proj, proj)
            how = "file" if "file" in c.verify else "plain"
        code, said = verify(w, proj, how, config, pub, key)
        row.update(verify=how, exit=code, reported=code == 1, said=said)
        return row
    except (OSError, RuntimeError, subprocess.SubprocessError) as e:
        row.update(skipped="error: " + type(e).__name__ + ": " + str(e)[:300])
        return row
    finally:
        moved_to = w.proj + " moved"
        if os.path.isdir(moved_to):
            shutil.move(moved_to, w.proj)
        w.restore(base)
        for d in ("received", "other config"):
            rmtree(os.path.join(w.root, d))


# ---------------------------------------------------------------- honest situations
def honest_list():
    H = []

    def add(cls, name, fn):
        H.append((cls, name, fn))

    def small(w, steps=9, **kw):
        return w.work(steps, **kw)

    for n, (steps, ses, tail) in enumerate(((0, 1, 0), (3, 1, 0), (12, 2, 0), (26, 3, 0), (60, 4, 0))):
        add("untouched", "%d steps" % steps, lambda w, s=steps, e=ses: [verify(small(w, s, sessions=e))])
    for how in ("env", "file"):
        for steps, tail in ((3, 0), (14, 0), (14, 5), (30, 3)):
            add("untouched, with fingerprints", "%s, %d steps, %d after" % (how, steps, tail),
                lambda w, h=how, s=steps, t=tail: [verify(small(w, s, sessions=2, tail=t), how=h)])
    add("untouched, with fingerprints", "fingerprints of two logs in one file", two_logs)
    for k in range(5):
        add("checked while hooks run", "round %d" % k, while_running)
    for k in range(3):
        add("moved folder", "checked at once, %d" % k, lambda w: moved(w, False))
        add("moved folder", "after more work, %d" % k, lambda w: moved(w, True))
    add("moved folder", "with fingerprints", lambda w: moved(w, True, "env"))
    for cut in (0.02, 0.3, 0.6, 0.97, 1.0):
        add("interrupted write", "log cut at %d%% of a line" % (cut * 100), lambda w, c=cut: torn(w, c, False))
        add("interrupted write", "cut at %d%%, then more work" % (cut * 100), lambda w, c=cut: torn(w, c, True))
    for k in range(6):
        add("interrupted write", "processes killed, round %d" % k, lambda w, k=k: killed(w, k))
    for k in range(5):
        add("sessions in parallel", "round %d" % k, lambda w, k=k: parallel(w, 2 + k))
    for k in range(3):
        add("read on another machine", "--pub, %d" % k, lambda w, k=k: elsewhere(w, True, False, 4 + 8 * k))
    add("read on another machine", "--pub and fingerprints", lambda w: elsewhere(w, True, True, 10))
    add("read on another machine", "no key given: may not know, must not accuse", lambda w: elsewhere(w, False, False, 6))
    # README.md says that a changed list of files is marked, docs/format.md that losing the
    # notes costs no trust: so this one is shown and not counted.
    add("not counted", "working notes lost", notes_lost)
    add("switched off and on", "by the environment", switched)
    return H


def two_logs(w):
    small = w.work(6)
    w2 = os.path.join(w.root, "second")
    os.makedirs(w2)
    w.hook("SessionStart", "other", proj=w2, source="startup")
    w.step(0, "other", proj=w2)
    w.fingerprint(w2)
    both_ = b""
    for p in sorted(glob.glob(os.path.join(w.out, "*"))):
        with open(p, "rb") as f:
            both_ += f.read()
        os.remove(p)
    with open(os.path.join(w.out, "all.jsonl"), "wb") as f:
        f.write(both_)
    if STANDIN == "ref":
        return [(0, "")]
    return [verify(w, how="file"), verify(w, w2, how="file")]


def while_running(w):
    w.work(4)
    end, res, err = time.time() + 2.5, [], []

    def busy(sid):
        try:
            w.hook("SessionStart", sid, source="startup")
            k = 0
            while time.time() < end:
                w.step((0, 6, 3)[k % 3], sid)
                k += 1
        except Exception as e:
            err.append(e)
    ts = [threading.Thread(target=busy, args=("busy-%d" % i,)) for i in range(3)]
    [t.start() for t in ts]
    while any(t.is_alive() for t in ts):
        res.append(verify(w))
    [t.join() for t in ts]
    if err:
        raise err[0]
    return res + [verify(w)]


def moved(w, more, how="plain"):
    w.work(8)
    new = os.path.join(w.root, "elsewhere", "new place")
    os.makedirs(os.path.dirname(new))
    shutil.move(w.proj, new)
    res = [verify(w, new, how)]
    if more:
        w.step(0, w.sids[0], proj=new)
        w.step(6, w.sids[0], proj=new)
        res.append(verify(w, new, how))
    return res


def torn(w, cut, more):
    """What a crash leaves: part of the new line in the log, the note as it was before."""
    w.work(7)
    p, before = w.logfile(), len(b"\n".join(w.lines())) + 1
    cfg = os.path.join(w.config, "omnilog")
    shutil.copytree(cfg, os.path.join(w.root, "cfg"))
    w.hook("PreToolUse", w.sids[0], tool_name="Bash", tool_use_id="toolu_x", tool_input={"command": "make all", "description": "Build"})
    with open(p, "rb") as f:
        b = f.read()
    line = b[before:]
    with open(p, "wb") as f:
        f.write(b[:before] + line[:max(1, int(len(line) * cut))])
    rmtree(cfg)
    shutil.move(os.path.join(w.root, "cfg"), cfg)
    res = [verify(w)]
    if more:
        w.step(0, w.sids[0])
        w.step(2, w.sids[0])
        res.append(verify(w))
    return res


def killed(w, k):
    w.work(4)
    t0 = time.time()
    w.step(7, w.sids[0])
    one = (time.time() - t0) / 2  # how long one hook takes here
    res = []
    for i in range(12):
        e = w.env()
        e["CLAUDE_PROJECT_DIR"] = w.proj
        w.put("work%d.txt" % i, "x" * 5000 * i)
        p = subprocess.Popen([w.prog, "hook"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=w.proj, env=e)
        inp = w.event("PreToolUse" if i % 2 else "PostToolUse", w.sids[0], tool_name="Bash", tool_use_id="toolu_k%d" % (i // 2),
                      tool_input={"command": "make part%d " % i + "a" * (i * 900), "description": "Part"}, tool_response={"stdout": "x" * i * 1000, "stderr": ""})
        try:
            p.stdin.write(inp)
            p.stdin.close()
        except OSError:
            pass
        time.sleep(one * w.rng.random() * 1.1)
        p.kill()
        p.wait()
        if i % 4 == 3:
            res.append(verify(w))
    w.step(0, w.sids[0])
    return res + [verify(w)]


def parallel(w, n):
    w.work(2)
    err = []

    def one(i):
        try:
            sid = "par-%d" % i
            w.hook("SessionStart", sid, source="startup")
            for k in range(6):
                w.step((0, 3, 6, 7, 4, 2)[(k + i) % 6], sid, ("agent%d" % i, "Explore") if k % 2 else None)
            w.stop(sid, 10 + i)
        except Exception as e:
            err.append(e)
    ts = [threading.Thread(target=one, args=(i,)) for i in range(n)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    if err:
        raise err[0]
    return [verify(w)]


def elsewhere(w, pub, prints, steps):
    w.work(steps)
    k = w.key()
    away, cfg = os.path.join(w.root, "received"), os.path.join(w.root, "other config")
    shutil.copytree(w.proj, away)
    os.makedirs(cfg)
    return [verify(w, away, "file" if prints else "plain", cfg, k.pub if pub else None, k)]


def notes_lost(w):
    w.work(7)
    d = os.path.dirname(w.logfile())
    for p in glob.glob(os.path.join(d, "index-*")) + [os.path.join(d, "open.json")]:
        os.remove(p)
    res = [verify(w)]
    w.step(0, w.sids[0])
    return res + [verify(w)]


def switched(w):
    w.work(4)
    w.hook("PreToolUse", w.sids[0], extra={"OMNILOG_ENABLED": "off"}, tool_name="Bash", tool_use_id="toolu_off", tool_input={"command": "true"})
    w.step(0, w.sids[0])
    return [verify(w)]


# ---------------------------------------------------------------- everything together
WORLDS = [("small", False, 7, 2, 0), ("middle", False, 30, 3, 0), ("mixed", False, 38, 2, 5), ("large", False, 110, 4, 0),
          ("small-outside", True, 14, 2, 5), ("middle-outside", True, 30, 3, 9), ("mixed-outside", True, 38, 2, 12), ("large-outside", True, 110, 4, 14)]


def second_project(w):
    """Another log on the same machine, signed with the same key."""
    w.second = os.path.join(w.root, "second project")
    os.makedirs(w.second)
    w.hook("SessionStart", "elsewhere-1", proj=w.second, source="startup")
    for k in (0, 2, 3, 6, 4, 7):
        w.step(k, "elsewhere-1", proj=w.second)


def main():
    global STANDIN
    ap = argparse.ArgumentParser()
    ap.add_argument("program")
    ap.add_argument("--standin", choices=("0", "1", "ref", "ref-inside"))
    ap.add_argument("--honest-only", action="store_true")
    ap.add_argument("--out", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "result.json"))
    ap.add_argument("--workers", type=int, default=min(8, max(4, os.cpu_count() or 4)))
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()
    STANDIN = a.standin
    prog, t0 = os.path.abspath(a.program), time.time()
    base = os.path.realpath(tempfile.mkdtemp(prefix="omnilog-tamper-"))
    rows, honest, problems = [], [], []
    try:
        todo = {n: [] for n, *_ in WORLDS}
        if not a.honest_only:
            turn = collections.Counter()
            names = [w[0] for w in WORLDS]
            for n, c in enumerate(cases()):
                inner, outer = names[:4], names[4:]
                pool = outer if c.level == "B" else inner + outer + inner
                if c.cls in ("delete", "whole log", "altered, then work goes on", "altered, then folder moved"):
                    pool = outer if c.level == "B" else inner  # no help from outside
                if c.verify and ("file" in c.verify or c.verify == "env"):
                    pool = [x for x in names if "outside" in x]
                k = c.level + "".join(pool)
                i = turn[k] % len(pool)
                turn[k] += 1
                todo[pool[i]].append((n, c))
        redo = []

        def do_world(i):
            name, anchored, steps, ses, tail = WORLDS[i]
            if not todo[name]:
                return []
            w = World(base, name, anchored, prog, SEED + i)
            w.work(steps, ses, tail=tail)
            second_project(w)
            log = w.recs = [json.loads(l) for l in w.lines()]
            mine = [d["seq"] for d in w.prints() if d["log"] == log[0]["info"]["log"]]
            last = max(mine) if mine else -1
            if w.key().pub != log[0]["info"]["pub"] or w.key().sign(log[1]["hash"]) != log[1]["sig"]:
                raise RuntimeError("this script's signatures do not match the program's")
            photo = w.photo()
            out = [run_case(w, photo, n, c, last) for n, c in todo[name]]
            if w.photo() != photo:
                raise RuntimeError("a case left something behind")
            w.info = dict(log=name, records=len(log), last_fingerprint=last)
            return w, photo, last, out

        def do_honest(j):
            cls, name, fn = HL[j]
            w = World(base, "honest-%02d" % j, "fingerprints" in cls or "fingerprints" in name, prog, 1000 + j,
                      "projet \u00e9t\u00e9" if j % 4 == 1 else "my project")
            r = dict(cls=cls, name=name)
            try:
                res = fn(w)
                codes = [c for c, _ in res]
                r.update(exits=codes, false_alarm=1 in codes, said=next((s for c, s in res if c == 1), res[-1][1]))
            except Exception as e:
                r.update(skipped=type(e).__name__ + ": " + str(e)[:300])
            return r

        HL = honest_list()
        with concurrent.futures.ThreadPoolExecutor(a.workers) as ex:
            fw = [ex.submit(do_world, i) for i in (range(len(WORLDS) - 1, -1, -1))]
            worlds = {}
            for f in fw:
                r = f.result()
                if r:
                    worlds[r[0].name] = r
            # a small log may lack the kind of record a case needs: use a larger one
            allc = {n: c for v in todo.values() for n, c in v}
            for name, (w, photo, last, out) in worlds.items():
                for row in out:
                    (redo if "skipped" in row else rows).append(row)
            for row in redo:
                c = allc[row["n"]]
                for name in ("mixed-outside", "large-outside", "middle-outside") if c.level == "B" or "outside" in row["log"] else ("mixed", "large", "middle"):
                    w, photo, last, _ = worlds[name]
                    row = run_case(w, photo, row["n"], c, last)
                    if "skipped" not in row:
                        break
                rows.append(row)
            honest = list(ex.map(do_honest, range(len(HL))))
        logs = [r[0].info for r in worlds.values()]
    finally:
        if a.keep:
            print("kept:", base)
        else:
            rmtree(base)
    rows.sort(key=lambda r: r["n"])
    summary = {}
    for lv in ("A", "B"):
        print("\nLevel %s: %s" % (lv, "log folder only" if lv == "A" else "has key and notes; at or before the last outside fingerprint"))
        cl = collections.OrderedDict()
        for r in rows:
            if r["level"] == lv and r["counted"] and "skipped" not in r:
                cl.setdefault(r["cls"], []).append(r["reported"])
        for k, v in cl.items():
            print("  %-50s %4d / %d" % (k, sum(v), len(v)))
        tot = [x for v in cl.values() for x in v]
        print("  %-50s %4d / %d" % ("ALL", sum(tot), len(tot)))
        summary[lv] = dict(reported=sum(tot), total=len(tot), classes={k: [sum(v), len(v)] for k, v in cl.items()})
    late = [r for r in rows if not r["counted"] and "skipped" not in r]
    print("\nAfter the last fingerprint, by level B (nothing is expected): %d of %d reported" % (sum(r["reported"] for r in late), len(late)))
    ok = [h for h in honest if "skipped" not in h and h["cls"] != "not counted"]
    for h in honest:
        if h["cls"] == "not counted":
            print("\nNot counted, the documents disagree: %s: exit %s" % (h["name"], h.get("exits", h.get("skipped"))))
    fa = [h for h in ok if h["false_alarm"]]
    print("\nHonest situations: %d false alarms / %d" % (len(fa), len(ok)))
    for k in collections.OrderedDict.fromkeys(h["cls"] for h in ok):
        v = [h for h in ok if h["cls"] == k]
        print("  %-50s %4d / %d" % (k, sum(h["false_alarm"] for h in v), len(v)))
    unsure = [h for h in ok if any(c not in (0, 1) for c in h["exits"])]
    print("  exit code other than 0 or 1: %d" % len(unsure))
    miss = [r for r in rows if r["counted"] and "skipped" not in r and not r["reported"]]
    skipped = [r for r in rows + honest if "skipped" in r]
    for title, v in (("NOT REPORTED", miss), ("FALSE ALARM", fa), ("COULD NOT BE MADE", skipped)):
        for r in v[:60]:
            print("%s: %s %s | %s | %s | %s" % (title, r.get("level", ""), r["cls"], r["name"], r.get("how", ""),
                                                 r.get("skipped", "exit %s" % r.get("exit", r.get("exits")))))
    sec = round(time.time() - t0, 1)
    print("\n%.1f s on %s" % (sec, platform.platform()))
    with open(prog, "rb") as f:
        ph = sha(f.read())
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(dict(program_sha256=ph, standin=STANDIN, system=platform.platform(), python=platform.python_version(), seconds=sec,
                       summary=summary, after_last_fingerprint=[sum(r["reported"] for r in late), len(late)],
                       honest=dict(false_alarms=len(fa), total=len(ok), not_sure=len(unsure)), could_not_be_made=len(skipped), logs=logs,
                       alterations=rows, honest_situations=honest), f, indent=1)


if __name__ == "__main__":
    main()
