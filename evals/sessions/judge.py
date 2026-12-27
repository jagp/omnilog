#!/usr/bin/env python3
"""Decides for each recorded session whether its replay ended with identical files.

  judge.py <plugin root> <out folder> <work folder>...

A session that does not match is never excused because of what differs from the record. It
is excused only by evidence that would be there without the record:

  clock/random  two replays, the second under a date more than a year ahead, do not agree
                with each other on EVERY file that differs from the record
  network       a command of the replay tried to reach another machine (seen by strace)

Both replays agree, no connection was tried, and still a file is not as recorded: FAILED.
"""
import concurrent.futures, json, os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
YEAR = 400 * 86400 + 5 * 3600 + 1234


def replay(work, plugin, out, **env):
    p = subprocess.run([HERE + "/replay.sh", work, plugin, out], env=dict(os.environ, **env), capture_output=True, text=True)
    try:
        return json.load(open(out))
    except Exception:
        return {"error": (p.stdout + p.stderr)[-500:]}


def connections(trace):
    """Attempts to reach another machine. Port 53 of this one is a name lookup."""
    found = {}
    if not os.path.exists(trace):
        return found
    for l in open(trace, errors="replace"):
        for port, a in re.findall(r"sin6?_port=htons\((\d+)\).*?\"([0-9a-fA-F:.]+)\"", l):
            local = a.startswith("127.") or a in ("::1", "0.0.0.0", "::") or a.startswith("::ffff:127.")
            if port != "0" and (not local or port == "53"):
                k = "name lookup" if port == "53" else f"{a}:{port}"
                found[k] = found.get(k, 0) + 1
    return found


def files(r):
    """What this replay made of each file that is not surely as recorded."""
    out = {d["path"]: (d["why"] if not d.get("got") else d["got"]) for d in r["differ"]}
    out.update({d["path"]: d["got"] for d in r.get("unsure") or []})
    return out


def judge(work, plugin, outdir):
    name = os.path.basename(work.rstrip("/"))
    base = os.path.join(outdir, name)
    one = replay(work, plugin, base + ".1.json")
    two = replay(work, plugin, base + ".2.json", SHIFT=str(YEAR), TRACE=base + ".net")
    v = {"session": name, "runs": 2}
    if "error" in one or "error" in two:
        return dict(v, verdict="FAILED", reason="the replay did not finish", evidence=one.get("error") or two.get("error"))
    v.update({k: one[k] for k in ("ran", "written", "applied", "changed", "files", "loose")}, text_check=one["uses"])
    a, b = files(one), files(two)
    vary = {p for p in set(a) | set(b) if a.get(p) != b.get(p)}
    differ = {d["path"] for d in one["differ"]}
    unsure = {d["path"] for d in one.get("unsure") or []}
    net = connections(base + ".net")
    v["clock_or_random_files"] = sorted(vary)
    if not differ and not (unsure & vary):
        v["verdict"] = "identical"
        if unsure:
            v["reason"] = "identical outside removed secrets; those could not be checked in: " + ", ".join(sorted(unsure)[:5])
        return v
    left = (differ | unsure) - vary if differ else set()
    if left and not net:
        # Chance can agree with itself once. More replays, still without the record.
        for n in (3, 4):
            c = replay(work, plugin, f"{base}.{n}.json", SHIFT=str(YEAR * n))
            v["runs"] = n
            if "error" not in c:
                c = files(c)
                vary |= {p for p in set(a) | set(c) if a.get(p) != c.get(p)}
        v["clock_or_random_files"] = sorted(vary)
        left = differ - vary
    left = sorted(left & differ)
    if not left:
        return dict(v, verdict="excluded", reason="clock or randomness",
                    evidence=f"{v['runs']} replays disagree with each other on every one of the {len(differ) or len(unsure & vary)} files: " + ", ".join(sorted(differ or unsure & vary)[:5]))
    if net:
        return dict(v, verdict="excluded", reason="network", evidence="tried to reach " + ", ".join(sorted(net)[:4]), unexplained_by_clock=left)
    why = {d["path"]: d["why"] for d in one["differ"]}
    return dict(v, verdict="FAILED", reason="the replays agree with each other and not with the record", evidence="; ".join(f"{p}: {why[p]}" for p in left[:8]))


def main():
    plugin, outdir, works = sys.argv[1], sys.argv[2], sys.argv[3:]
    os.makedirs(outdir, exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(int(os.environ.get("JOBS", "3"))) as ex:
        rows = list(ex.map(lambda w: judge(os.path.abspath(w), os.path.abspath(plugin), outdir), works))
    json.dump(rows, open(os.path.join(outdir, "verdicts.json"), "w"), indent=1, ensure_ascii=False)
    for r in rows:
        print(f"{r['session']:<20} {r['verdict']:<10} {r.get('changed', '-'):>4} changed  {r.get('ran', '-'):>3} ran  {r.get('reason', '')}  {r.get('evidence', '')}"[:400])
    n = {k: sum(r["verdict"] == k for r in rows) for k in ("identical", "excluded", "FAILED")}
    print("  ".join(f"{k}: {c}" for k, c in n.items()))
    sys.exit(1 if n["FAILED"] else 0)


main()
