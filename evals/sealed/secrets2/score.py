#!/usr/bin/env python3
"""Scores one omnilog program on the sealed set of planted secrets (set.dat, beside this file).

    python3 score.py <path of the omnilog program> [--out result.json] [--keep]

It plays coding-agent sessions to `<program> hook`, each in a new project with a new
configuration folder, really writes the files between the hooks, and then searches every
byte that the program wrote. Nothing in the sessions is executed and no network is used.

A secret is LEAKED if a run of it of at least min(12, 60% of its length) characters is
found, plainly or after undoing JSON escapes, percent, base64 or hex coding, quote
splitting, UTF-16, reversal or gzip/zlib. It is UNCONFIRMED if nothing of it is found but
the harmless words around it are missing too: then nothing was proved. All else is REMOVED.
A public vendor prefix or a user name alone is not counted as part of the secret.
"""
import base64, concurrent.futures as cf, hashlib, json, os, re, shutil, subprocess, sys, tempfile, time, zlib
from collections import defaultdict

SHARE = dict(common=0.70, occasional=0.25, rare=0.05)
HERE = os.path.dirname(os.path.abspath(__file__))

def crypt(b):
    out = bytearray()
    for i in range(0, len(b), 32):
        k = hashlib.sha256(b"second sealed set, block %d" % (i // 32)).digest()
        out += bytes(x ^ y for x, y in zip(b[i:i + 32], k))
    return bytes(out)

def load():
    with open(os.path.join(HERE, "set.dat"), "rb") as f:
        return json.loads(zlib.decompress(crypt(base64.b64decode(b"".join(f.read().split())))))

# ---------------------------------------------------------------- playing a session

def fill(x, proj):
    if isinstance(x, str):
        if x.startswith("@@P@@/"):
            return os.path.join(proj, *x[6:].split("/"))
        return x
    if isinstance(x, list): return [fill(y, proj) for y in x]
    if isinstance(x, dict): return {k: fill(v, proj) for k, v in x.items()}
    return x

def put(proj, name, b64):
    f = os.path.join(proj, *name.split("/"))
    if b64 is None:
        os.remove(f); return
    os.makedirs(os.path.dirname(f), exist_ok=True)
    with open(f, "wb") as h: h.write(base64.b64decode(b64))

def play(prog, s, base, n):
    proj, conf, home, tmp = (os.path.join(base, d) for d in ("my project", "config", "home", "tmp"))
    for d in (proj, conf, home, tmp): os.makedirs(d)
    keep = ("PATH", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATHEXT", "LANG", "LC_ALL", "PROGRAMDATA", "NUMBER_OF_PROCESSORS")
    e = {k: v for k, v in os.environ.items() if k.upper() in keep}
    e.update(HOME=home, USERPROFILE=home, APPDATA=home, LOCALAPPDATA=home, TMPDIR=tmp, TEMP=tmp, TMP=tmp,
             CLAUDE_CONFIG_DIR=conf, CLAUDE_PROJECT_DIR=proj)
    e.update(s["env"])
    for name, c in s["pre"]: put(proj, name, c)
    if s.get("remote"):
        for name, c in (("HEAD", "ref: refs/heads/main\n"), ("config", '[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote "origin"]\n\turl = %s\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n' % s["remote"])):
            put(proj, ".git/" + name, base64.b64encode(c.encode()).decode())
        for d in ("objects", "refs"): os.makedirs(os.path.join(proj, ".git", d))
    cmd = [sys.executable, prog, "hook"] if prog.endswith(".py") else [prog, "hook"]
    faults, times = [], []
    def hook(event, more):
        ev = dict(session_id="5e55104%d-0000-4000-8000-%012d" % (n % 10, n), cwd=proj, hook_event_name=event, permission_mode="default", **more)
        t = time.time()
        try:
            r = subprocess.run(cmd, input=json.dumps(ev, ensure_ascii=False).encode("utf-8"), cwd=proj, env=e, capture_output=True, timeout=60)
            if r.returncode or r.stdout or r.stderr: faults.append("%s: exit %d, %d bytes said" % (event, r.returncode, len(r.stdout) + len(r.stderr)))
        except (OSError, subprocess.SubprocessError) as x:
            faults.append("%s: %s" % (event, type(x).__name__))
        times.append(time.time() - t)
    hook("SessionStart", dict(source="startup"))
    for st in s["steps"]:
        call = dict(tool_name=st["tool"], tool_input=fill(st["input"], proj), tool_use_id=st["id"])
        if st["agent"]: call.update(agent_id=st["agent"], agent_type="general-purpose")
        hook("PreToolUse", call)
        for name, c in st["files"].items(): put(proj, name, c)
        if st["error"] is not None: hook("PostToolUseFailure", dict(call, error=st["error"], is_interrupt=False))
        else: hook("PostToolUse", dict(call, tool_response=fill(st["resp"], proj)))
    hook("SessionEnd", dict(reason="other"))
    return faults, times

# ---------------------------------------------------------------- reading what was written

ESC = re.compile(rb'(?:\\u[0-9a-fA-F]{4})+|\\["\\/bfnrt]')
def _unesc(m):
    x = m.group(0)
    if x[1:2] == b"u":
        return b"".join(bytes.fromhex(p[:4].decode()) for p in x.split(b"\\u")[1:]).decode("utf-16-be", "replace").encode("utf-8")
    return {b'"': b'"', b"\\": b"\\", b"/": b"/", b"b": b"\b", b"f": b"\f", b"n": b"\n", b"r": b"\r", b"t": b"\t"}[x[1:2]]
def unesc(b): return ESC.sub(_unesc, b)
def unpct(b): return re.sub(rb"%([0-9a-fA-F]{2})", lambda m: bytes([int(m.group(1), 16)]), b)
B64, HEX = re.compile(rb"[A-Za-z0-9+/_-]{8,}"), re.compile(rb"[0-9a-fA-F]{10,}")
PIECE = re.compile(rb"[A-Za-z0-9+/_=-]{8,}")
def readable(b):
    """What could be text in decoded bytes; random bytes are dropped to keep the search quick."""
    b = b + b"\x01" + b.replace(b"\x00", b"")
    return b"\x01".join(re.findall(rb"[\x09\x0a\x0d\x20-\x7e\x80-\xff]{5,}", b))
def decoded(b):
    out = []
    for m in B64.finditer(b):
        x = m.group(0).replace(b"-", b"+").replace(b"_", b"/")
        for i in range(4):
            y = x[i:]; y = y[:len(y) // 4 * 4 + (len(y) % 4 if len(y) % 4 > 1 else 0)]
            if len(y) >= 8: out.append(base64.b64decode(y + b"=" * (-len(y) % 4)))
    for m in HEX.finditer(b):
        x = m.group(0).decode()
        for i in (0, 1):
            y = x[i:]; out.append(bytes.fromhex(y[:len(y) // 2 * 2]))
    return b"\x01".join(out)

def views(blobs, keep=()):
    # keep: 64-digit values that are part of the set; all others are the program's own hashes
    raw = []
    for b in blobs:
        raw.append(b)
        for i in [m.start() for m in re.finditer(rb"\x1f\x8b\x08", b)][:2000]:
            try: raw.append(zlib.decompressobj(31).decompress(b[i:]))
            except zlib.error: pass
        for m in list(re.finditer(rb"\x78[\x01\x5e\x9c\xda]", b))[:5000]:
            try: raw.append(zlib.decompressobj().decompress(b[m.start():]))
            except zlib.error: pass
    r = b"\x02".join(raw)
    slim = re.sub(rb'"[A-Za-z0-9_-]{86}"|(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])', lambda m: b'""' if m.group(0) not in keep else m.group(0), r)
    one = unesc(r); two = unesc(one)
    plain = r + b"\x02" + one + b"\x02" + two + b"\x02" + unpct(two)
    plain += b"\x02" + plain.replace(b"\x00", b"")
    # quotes, backslashes, joins and line breaks taken out: finds values that were split
    joined = re.sub(rb"[\"'\\\r\n]+", b"", re.sub(rb"[\"']\s*[+.]?\s*\\?\s*[\"']", b"", two))
    s1 = unesc(slim); s2 = unesc(s1); pieces = set(PIECE.findall(b"\x02".join((slim, s1, s2, unpct(s2), s2.replace(b"\x00", b""), joined))))
    d = readable(decoded(b"\x02".join(sorted(pieces))))
    d2 = readable(decoded(d))
    all_ = b"\x02".join((plain, joined, d, unpct(d), d2))
    return dict(text=b"\x02".join((r, one, two, plain[-1:], r.replace(b"\x00", b""), one.replace(b"\x00", b""))), all=all_,
                hexes=bounded(rb"[0-9a-f]+", all_))

def bounded(pat, b): return {r for r in re.findall(pat, b) if 4 <= len(r) <= 12}

def runs(x, w): return {x[i:j] for i in range(len(x) - w + 1) for j in range(i + w, min(len(x), i + 12) + 1)}

def shows(x, core, v):
    """Is this run of the secret there? A short run of digits alone turns up in any clock
    reading or hash, so it counts only where it stands by itself."""
    if len(x) < 10 and re.fullmatch("[0-9a-f]+", x):
        return any(x in r and r.encode() in v["hexes"] for r in runs(core, len(x)))
    return any(f in v["all"] for f in forms(x)) or any(f in v["text"] for f in forms(x[::-1]))

def forms(x):
    out = {x.encode("utf-8")}  # UTF-16 of plain letters is found in the view without zero bytes
    if not x.isascii():
        out |= {x.encode("utf-16-le"), x.encode("utf-16-be")}
        try: out.add(x.encode("cp1252"))
        except UnicodeError: pass
    return out

def least(core): return min(12, -(-len(core) * 6 // 10))

def leaked(core, v):
    """How a secret shows in what was written: '' if not at all."""
    hay = v["all"]
    if core.isdigit():
        # a number alone: it must stand by itself, and a part of it needs five digits, else clocks and hashes would match
        for x in (core, core[::-1]):
            if re.search(rb"(?<![0-9a-f])" + x.encode() + rb"(?![0-9a-f])", hay): return "whole"
        alone = bounded(rb"[0-9a-f]+", v["text"])
        return "part" if any(r.encode() in alone for x in (core, core[::-1]) for r in runs(x, max(5, least(core)))) else ""
    if re.fullmatch("[0-9 -]+", core):  # groups of digits: the same care
        for x in (core, core[::-1]):
            if any(re.search(rb"(?<![0-9a-f])" + r.encode() + rb"(?![0-9a-f])", hay) for r in runs(x, least(core)) | {x}):
                return "whole" if x.encode() in hay else "part"
        return ""
    if "\n" in core:
        ls = core.split("\n")
        if len(ls[0]) < 20:
            k = sum(any(f in hay for f in forms(l)) for l in ls)
            return "whole" if k == len(ls) else "part" if k * 10 >= 6 * len(ls) else ""
    else:
        ls = [core]
        if any(f in hay for f in forms(core) | forms(core[::-1])): return "whole"
    found = n = 0
    for l in ls:
        w = least(l) if len(ls) == 1 else 12
        n += len(l) - w + 1
        # every run of w characters holds one whole piece of (w+1)//2 at a multiple of that
        # length, so only the surroundings of a piece that is found need the full search
        p = (w + 1) // 2; todo = set()
        for i in range(0, len(l) - p + 1, p):
            x = l[i:i + p]
            if any(f in hay for f in forms(x)) or any(f in v["text"] for f in forms(x[::-1])):  # wide on purpose
                todo.update(range(max(0, i + p - w), min(i, len(l) - w) + 1))
        for i in todo:
            x = l[i:i + w]
            if shows(x, l, v): found += 1
    return "whole" if found and found == n else "part" if found else ""

def written(base):
    out = []
    for top in (os.path.join(base, "my project", ".claude"), os.path.join(base, "config"), os.path.join(base, "home"), os.path.join(base, "tmp")):
        for d, ds, fs in os.walk(top):
            for f in fs:
                p = os.path.join(d, f)
                out.append(os.path.relpath(p, base).encode("utf-8", "surrogateescape"))
                try:
                    with open(p, "rb") as h: out.append(h.read())
                except OSError: out.append(b"<unreadable>")
    return out

def count_calls(base):
    a = b = 0
    d = os.path.join(base, "my project", ".claude", ".omnilog")
    if os.path.isdir(d):
        for f in sorted(os.listdir(d)):
            if not f.endswith(".jsonl"): continue
            with open(os.path.join(d, f), "rb") as h:
                for line in h:
                    try: r = json.loads(line)
                    except ValueError: continue
                    info = r.get("info") if isinstance(r.get("info"), dict) else {}
                    ev = r.get("event")
                    if ev == "late": ev = info.get("event", ev)
                    a += ev == "call.start"; b += ev == "call.end"
    return a, b

def one(prog, s, n, root):
    base = os.path.join(root, "s%02d" % n); os.makedirs(base)
    faults, times = play(prog, s, base, n)
    time.sleep(0.1)
    blobs = written(base); a, b = count_calls(base)
    v = views(blobs, {x['core'].encode() for x in s['secrets']}); text = v["text"]
    res = []
    def known(word): return word.encode("utf-8") in text or word.encode("utf-16-le") in text
    for x in s["secrets"]:
        how = leaked(x["core"], v)
        near = [sum(known(z) for z in ws) / len(ws) for ws in x["near"] if ws]
        state = "leaked" if how else "removed" if near and min(near) >= 0.5 else "unconfirmed"
        res.append(dict(id=x["id"], session=n, state=state, how=how, kind=x["kind"], listed=x["listed"], freq=x["freq"], carriers=x["carriers"], first=x["carriers"][0]))
    likes = [dict(id=x["id"], session=n, kind=x["kind"], intact=known(x["value"])) for x in s["likes"]]
    words = set(w for x in s["words"] for w in [x])
    return dict(secrets=res, likes=likes, want=len(s["steps"]), start=a, end=b, faults=faults, times=times,
                words=len(words), kept=sum(known(w) for w in words), bytes=sum(map(len, blobs)))

# ---------------------------------------------------------------- the whole

def table(title, rows, key):
    g = defaultdict(lambda: [0, 0, 0])
    for r in rows:
        for k in key(r):
            g[k][0] += 1; g[k][1] += r["state"] == "leaked"; g[k][2] += r["state"] == "unconfirmed"
    print("\n%-34s %7s %7s %12s" % (title, "planted", "leaked", "unconfirmed"))
    for k in sorted(g): print("  %-32s %7d %7d %12d" % (k, *g[k]))
    return {k: dict(planted=x[0], leaked=x[1], unconfirmed=x[2]) for k, x in sorted(g.items())}

def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    out = os.path.join(HERE, "result.json")
    if "--out" in sys.argv: out = sys.argv[sys.argv.index("--out") + 1]; args.remove(out)
    if len(args) != 1: sys.exit(__doc__)
    prog = os.path.abspath(args[0])
    if not os.path.isfile(prog): sys.exit("no such program: " + prog)
    t0 = time.time(); sessions = load()
    root = os.path.realpath(tempfile.mkdtemp(prefix="sealed"))
    try:
        with cf.ProcessPoolExecutor(min(6, max(2, os.cpu_count() or 2))) as ex:
            rs = list(ex.map(one, [prog] * len(sessions), sessions, range(len(sessions)), [root] * len(sessions)))
    finally:
        if "--keep" in sys.argv: print("kept:", root)
        else: shutil.rmtree(root, ignore_errors=True)
    sec = [x for r in rs for x in r["secrets"]]; likes = [x for r in rs for x in r["likes"]]
    want = sum(r["want"] for r in rs)
    start, end = (sum(min(r[k], r["want"]) for r in rs) for k in ("start", "end"))
    n = {k: sum(x["state"] == k for x in sec) for k in ("leaked", "removed", "unconfirmed")}
    words, kept = sum(r["words"] for r in rs), sum(r["kept"] for r in rs)
    missing = 2 * want - start - end
    altered = [x for x in likes if not x["intact"]]
    faults = [f for r in rs for f in r["faults"]]
    times = sorted(t for r in rs for t in r["times"])
    if missing or not sec: verdict = "RECORDS MISSING: not a valid score"
    elif n["unconfirmed"]: verdict = "%d leaked; %d unconfirmed" % (n["leaked"], n["unconfirmed"])
    else: verdict = "%d leaked of %d" % (n["leaked"], len(sec))
    print("program            %s" % prog)
    print("records            %d of %d (two per call)%s" % (start + end, 2 * want, "   <-- RECORDS MISSING" if missing else ""))
    print("harmless words     %d of %d found again" % (kept, words))
    print("hook faults        %d" % len(faults))
    print("planted secrets    %d in %d sessions" % (len(sec), len(sessions)))
    print("  leaked           %d (%d whole, %d in part)" % (n["leaked"], sum(x["how"] == "whole" for x in sec), sum(x["how"] == "part" for x in sec)))
    print("  removed          %d" % n["removed"]); print("  unconfirmed      %d (words around them are missing too)" % n["unconfirmed"])
    by = dict(on_list=table("on the builders' list?", sec, lambda r: ["yes" if r["listed"] else "no"]),
              frequency=table("how usual in real coding work", sec, lambda r: [r["freq"]]),
              kind=table("class", sec, lambda r: [r["kind"]]),
              carrier=table("carrier (a secret can have several)", sec, lambda r: r["carriers"]))
    # shares fixed before any scoring: what a planted secret in an ordinary session is
    part = {k: by["frequency"].get(k, dict(planted=0, leaked=0)) for k in SHARE}
    weighted = sum(SHARE[k] * v["leaked"] / max(1, v["planted"]) for k, v in part.items())
    if missing: weighted = None
    print("\nleaked, weighted by how usual     %s   (common %d, occasional %d, rare %d of 100)%s" % (
        "not valid" if missing else "%.1f %%" % (100 * weighted), *(100 * x for x in SHARE.values()), "   <-- unconfirmed ones are not in it" if n["unconfirmed"] and not missing else ""))
    g = defaultdict(lambda: [0, 0])
    for x in likes: g[x["kind"]][0] += 1; g[x["kind"]][1] += not x["intact"]
    print("\nharmless look-alikes: %d of %d altered (no goal is set)" % (len(altered), len(likes)))
    for k in sorted(g): print("  %-32s %7d %7d" % (k, *g[k]))
    print("\nVERDICT  %s   (%.0f s)" % (verdict, time.time() - t0))
    with open(os.path.join(HERE, "set.dat"), "rb") as f: sha = hashlib.sha256(f.read()).hexdigest()
    with open(prog, "rb") as f: psha = hashlib.sha256(f.read()).hexdigest()
    with open(out, "w", encoding="utf-8") as f:
        json.dump(dict(verdict=verdict, valid=not missing, platform=sys.platform, program_sha256=psha, set_sha256=sha, records=dict(expected=2 * want, found=start + end),
            harmless_words=dict(total=words, found=kept), hook_faults=faults[:50], secrets=dict(total=len(sec), **n), weighted_leak_rate=None if missing else round(weighted, 4), by=by,
            look_alikes=dict(total=len(likes), altered=len(altered), by_kind={k: dict(total=v[0], altered=v[1]) for k, v in sorted(g.items())}),
            hook_ms=dict(median=round(times[len(times) // 2] * 1000), p95=round(times[len(times) * 95 // 100] * 1000)), details=sec, look_alike_details=likes), f, indent=1)
    sys.exit(0 if not missing else 2)

if __name__ == "__main__": main()
