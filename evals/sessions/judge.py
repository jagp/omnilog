#!/usr/bin/env python3
"""Decides for each recorded session whether its replay ended with identical files.

  judge.py <plugin root> <out folder> <work folder>...

A session that does not match is never excused because of what differs from the record. It
is excused only by evidence that would be there without the record:

  clock/random  replays do not agree with each other on EVERY file that differs from the
                record. The second runs under a date more than a year ahead. If something is
                left to explain, a third and a fourth run on one processor and on two: a tool
                that prints in the order in which its threads end is random too
  network       a command of the replay tried to reach another machine (seen by strace)
                AND went another way than recorded; the files that differ are those of that
                command and of the steps after it. A connection that changed nothing (a tool
                looking for its own updates) excuses nothing.

Both replays agree, no connection was tried, and still a file is not as recorded: FAILED.
One such case is named apart, and counts neither as identical nor as excluded: "secret" is
a session that ends identical only when the values the log removed are handed back, from
the .env files that the work folder still has (each checked against its fingerprint).
"""
import concurrent.futures, json, os, re, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
YEAR = 400 * 86400 + 5 * 3600 + 1234


def replay(work, plugin, out, **env):
    p = subprocess.run([HERE + "/replay.sh", work, plugin, out], env=dict(os.environ, **env), capture_output=True, text=True)
    try:
        return json.load(open(out))
    except Exception:
        return {"error": (p.stdout + p.stderr)[-500:]}


def connections(trace):
    """(time, place) of each attempt to reach another machine. Port 53 of this one is a name lookup."""
    found = []
    if not os.path.exists(trace):
        return found
    for l in open(trace, errors="replace"):
        t = re.match(r"\s*\d+\s+([\d.]+) ", l)
        for port, a in re.findall(r"sin6?_port=htons\((\d+)\).*?\"([0-9a-fA-F:.]+)\"", l):
            local = a.startswith("127.") or a in ("::1", "0.0.0.0", "::") or a.startswith("::ffff:127.")
            if t and port != "0" and (not local or port == "53"):
                found.append((float(t[1]), "a name server" if port == "53" else f"{a}:{port}"))
    return found


def by_network(r, net):
    """Files whose difference begins at, or after, a command that wanted the network and
    went another way without it. Also the places it wanted."""
    began, places, out, seen = False, set(), set(), set()
    for s in r["steps"]:
        end = s.get("to") or float("inf")
        here = {p for t, p in net if s.get("from") and s["from"] <= t <= end}
        broke = {d.rsplit(": ", 1)[0] for d in s.get("differ") or []}
        seen |= broke
        if here and (broke or "!!" in s.get("note", "")):
            began = True
            places |= here
        if began:
            out |= broke
    if began:
        out |= {d["path"] for d in r["differ"]} - seen  # noticed only at the end
    return out, places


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
    by_net, places = by_network(two, connections(base + ".net"))
    v["clock_or_random_files"] = sorted(vary)
    if not differ and not (unsure & vary):
        v["verdict"] = "identical"
        if unsure:
            v["reason"] = "identical outside removed secrets; those could not be checked in: " + ", ".join(sorted(unsure)[:5])
        return v
    left = differ - vary - by_net
    if left:
        # Chance can agree with itself once. More replays, still without the record.
        for n, cpus in ((3, "0"), (4, "1,2")):
            c = replay(work, plugin, f"{base}.{n}.json", SHIFT=str(YEAR * n), CPUS=cpus)
            v["runs"] = n
            if "error" not in c:
                c = files(c)
                vary |= {p for p in set(a) | set(c) if a.get(p) != c.get(p)}
        v["clock_or_random_files"] = sorted(vary)
        left -= vary
    left = sorted(left)
    if not left and differ & by_net - vary:
        return dict(v, verdict="excluded", reason="network", evidence=f"a command tried to reach {', '.join(sorted(places)[:4])} and failed; it or later steps make: " + ", ".join(sorted(differ & by_net)[:5]))
    if not left:
        return dict(v, verdict="excluded", reason="clock or randomness" + (" (order of parallel work)" if v["runs"] > 2 else ""),
                    evidence=f"{v['runs']} replays disagree with each other on every one of the {len(differ) or len(unsure & vary)} files: " + ", ".join(sorted(differ or unsure & vary)[:5]))
    envs = [os.path.join(work, f) for f in os.listdir(work) if f.startswith(".env") and os.path.isfile(os.path.join(work, f))]
    if envs:
        with tempfile.NamedTemporaryFile("wb", suffix=".env") as t:
            for f in envs:
                t.write(open(f, "rb").read() + b"\n")
            t.flush()
            c = replay(work, plugin, base + ".secret.json", SECRETS=t.name)
        if "error" not in c and not {d["path"] for d in c["differ"]} - vary - by_net:
            return dict(v, verdict="secret", reason="depends on the value of a removed secret; identical when that is handed back", evidence=", ".join(left[:8]))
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
    n = {k: sum(r["verdict"] == k for r in rows) for k in ("identical", "excluded", "secret", "FAILED")}
    print("  ".join(f"{k}: {c}" for k, c in n.items()))
    sys.exit(1 if n["FAILED"] or n["secret"] else 0)


main()
