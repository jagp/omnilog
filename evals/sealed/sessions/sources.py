"""Fetches the test projects from the public package registries, pinned by SHA-256."""
import hashlib, io, json, os, pathlib, re, shutil, subprocess, sys, tarfile, time, urllib.parse, urllib.request, zipfile, tempfile

HERE = pathlib.Path(__file__).resolve().parent


def url(s):
    k, n, v = s["from"], s["name"], s["version"]
    if k == "goproxy":  # the registry of Go modules serves any public repository's files
        n = "".join("!" + c.lower() if c.isupper() else c for c in n)
        return f"https://proxy.golang.org/{n}/@v/{urllib.parse.quote(v, safe='+')}.zip"
    if k == "crates":
        return f"https://static.crates.io/crates/{n}/{n}-{v}.crate"
    if k == "npm":
        return f"https://registry.npmjs.org/{n}/-/{n.split('/')[-1]}-{v}.tgz"
    if k == "cpan":
        return f"https://www.cpan.org/authors/id/{s['author']}/{n}-{v}.tar.gz"
    if k == "pypi":
        d = json.load(urllib.request.urlopen(f"https://pypi.org/pypi/{n}/{v}/json", timeout=60))
        return next(u["url"] for u in d["urls"] if u["packagetype"] == "sdist")
    raise ValueError(k)


def get(address):
    for n in range(4):
        try:
            return urllib.request.urlopen(address, timeout=90).read()
        except Exception:
            if n == 3:
                raise
            time.sleep(2 ** n)


def clear(text):
    """Made-up secrets are stored encoded, so that no scanner takes them for a leak."""
    return re.sub(r"\{\{enc:([0-9a-f]+)\}\}", lambda m: bytes(c ^ 0x55 for c in bytes.fromhex(m[1])).decode(), text)


def hide(text):
    return "{{enc:" + bytes(c ^ 0x55 for c in text.encode()).hex() + "}}"


def fetch(s, into, pin=True):
    """Puts the project's files into the folder `into` (which must not exist)."""
    data = get(url(s))
    digest = hashlib.sha256(data).hexdigest()
    if pin and digest != s["sha256"]:
        raise RuntimeError(f"{s['name']}: the registry served other bytes than before")
    files = {}
    if s["from"] == "goproxy":
        top = f"{s['name']}@{s['version']}/"
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for i in z.infolist():
                if i.filename.startswith(top) and not i.is_dir():
                    files[i.filename[len(top):]] = (z.read(i), 0)
    else:
        with tarfile.open(fileobj=io.BytesIO(data)) as t:
            for m in t:
                if m.isfile() and "/" in m.name:
                    files[m.name.split("/", 1)[1]] = (t.extractfile(m).read(), m.mode)
    into = pathlib.Path(into)
    into.mkdir(parents=True)
    for name, (body, mode) in files.items():
        parts = pathlib.PurePosixPath(name).parts
        if ".." in parts or name.startswith("/") or ":" in name:
            raise RuntimeError(f"bad name {name}")
        f = into.joinpath(*parts)
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(body)
        # The module zip has lost the execute bits; a clone has them.
        if os.name != "nt" and (mode & 0o100 or s["from"] == "goproxy" and body.startswith(b"#!")):
            f.chmod(0o755)
    return digest


def prepare(s, folder, env=None):
    """What a developer has done before the session: install the project's dependencies."""
    for name, text in (s.get("add") or {}).items():
        f = pathlib.Path(folder, name)
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(clear(text).encode())
    for name in s.get("drop") or []:
        f = pathlib.Path(folder, name)
        shutil.rmtree(f) if f.is_dir() else f.unlink()
    if s.get("npm"):  # beside the project, so that package.json's other needs stay out
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            pathlib.Path(d, "package.json").write_text('{"private":true}')
            run(s, ["npm", "install", "--no-audit", "--no-fund", "--ignore-scripts", *s["npm"]], d, env)
            if pathlib.Path(d, "node_modules").is_dir():
                shutil.move(str(pathlib.Path(d, "node_modules")), str(pathlib.Path(folder, "node_modules")))
    for cmd in s.get("setup") or []:
        run(s, cmd, folder, env)


def run(s, cmd, folder, env):
    exe = shutil.which(cmd[0])
    r = subprocess.run([exe or cmd[0], *cmd[1:]], cwd=folder, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=400) if exe else None
    if not r or r.returncode:
        print(f"  setup of {s['id']}: {' '.join(cmd)} did not work here: {(r.stderr if r else 'not installed')[-200:]}", file=sys.stderr)
