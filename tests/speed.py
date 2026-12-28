#!/usr/bin/env python3
"""Times what a tool call waits for: both hooks, started the way Claude Code starts them.

    speed.py <omnilog program or bin/omnilog script> [files] [calls]

Prints JSON. Each hook is a new process, started without a shell, fed one event on stdin.
A call's wait is its PreToolUse hook plus its PostToolUse hook; the command really changes
a file, so the look at the project's files is part of the time.
"""
import json, os, pathlib, platform, statistics, subprocess, sys, tempfile, time

prog, files, calls = sys.argv[1], int((sys.argv + ["1000"])[2]), int((sys.argv + ["", "60"])[3] if len(sys.argv) > 3 else 60)
prog = str(pathlib.Path(prog).resolve())
with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
    project = pathlib.Path(tmp, "project")
    for n in range(files):
        f = project / "src" / f"part{n % 50}" / f"file{n}.py"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(f"def f{n}(x):\n    return x + {n}\n" * 40)
    env = {**os.environ, "CLAUDE_CONFIG_DIR": str(pathlib.Path(tmp, "config")), "CLAUDE_PROJECT_DIR": str(project)}
    for k in ("OMNILOG_FILE", "OMNILOG_ENABLED"):
        env.pop(k, None)

    def hook(**event):
        event = {"session_id": "speed", "cwd": str(project), **event}
        data = json.dumps(event).encode()
        t = time.perf_counter()
        subprocess.run([prog, "hook"], input=data, env=env, check=True)
        return (time.perf_counter() - t) * 1000

    def bare():
        t = time.perf_counter()
        subprocess.run([prog, "version"], stdout=subprocess.DEVNULL, env=env, check=True)
        return (time.perf_counter() - t) * 1000

    first = hook(hook_event_name="SessionStart", source="startup")
    pre, post, both, start = [], [], [], []
    out = "ok line of ordinary test output\n" * 60
    for n in range(calls):
        call = {"tool_name": "Bash", "tool_use_id": f"call{n}", "tool_input": {"command": f"echo {n} > note.txt && python -m pytest -q", "description": "Run tests"}}
        a = hook(hook_event_name="PreToolUse", **call)
        (project / "note.txt").write_text(str(n))
        b = hook(hook_event_name="PostToolUse", tool_response={"stdout": out, "stderr": ""}, duration_ms=5, **call)
        pre.append(a); post.append(b); both.append(a + b); start.append(bare())
    log = project / ".claude" / ".omnilog" / "log.jsonl"
    got = sum(1 for line in log.open() if '"event":"call.' in line)
    assert got == 2 * calls, f"{got} records for {calls} calls"

def q(v, p): return round(sorted(v)[min(len(v) - 1, int(len(v) * p))], 1)
print(json.dumps({"system": platform.system(), "machine": platform.machine(), "files": files, "calls": calls,
    "session_start_ms": round(first, 1), "pre_ms": round(statistics.median(pre), 1), "post_ms": round(statistics.median(post), 1),
    "call_median_ms": round(statistics.median(both), 1), "call_p95_ms": q(both, .95), "hook_median_ms": round(statistics.median(pre + post), 1),
    "of_which_starting_a_program_ms": round(statistics.median(start), 1)}))
