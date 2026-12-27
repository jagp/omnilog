# omnilog

**A trustworthy record of what a coding agent did.** omnilog is a Claude Code plugin for
teams that must be able to check. It records every tool call: the true command with
secrets removed, the files before and after, the result, and which agent did it. It can
prove that the record was not altered, and it can run a session again and compare every
file.

It works on Windows, Mac and Linux. It records; it does not judge or block anything.

## Install

```text
/plugin marketplace add jagp/interface-layer
/plugin install omnilog@interface-layer
```

Nothing else is needed: the programs for each system are in `bin/`. To try a checkout for
one session, run `claude --plugin-dir <folder>`.

Your Claude Code must support hooks in exec form (`command` with `args`). 2.1.358 does.

## Use

The program is `bin/omnilog` in the plugin's folder.

| Command                         | What it does                                                              |
| ------------------------------- | ------------------------------------------------------------------------- |
| `omnilog show`                  | reads the record, one line per event; `--session`, `-n`, `--json`         |
| `omnilog verify`                | says INTACT (exit 0), ALTERED (exit 1) and where, or that it cannot tell (2) |
| `omnilog replay --image <name>` | runs a session again in a new container with no network, compares files   |
| `omnilog anchor`                | sends the log's fingerprint to the outside place now, or prints it        |
| `omnilog status`                | where this project's log is, and how it is protected                      |

```text
2026-12-27 01:01:47  10    ce6bf75d  main   Edit  /work/toolz/toolz/tests/test_itertoolz.py
2026-12-27 01:01:47  11    ce6bf75d  main     Edit done (41 ms)  [~toolz/tests/test_itertoolz.py]
2026-12-27 01:01:50  12    ce6bf75d  main   Bash  python -m pytest -q 2>&1 | tail -15
2026-12-27 01:01:51  13    ce6bf75d  main     Bash done (690 ms)
```

## What is recorded

Two records per tool call, one before it runs and one after, so a command that ends the
session, or was refused, still shows. Also: session start and end, each response with its
real token count, and files that changed while no recorded call was running. The log is
`.claude/.omnilog/log.jsonl`; file contents are stored beside it, once each, by their
sha256. [docs/format.md](docs/format.md) describes every field.

Your prompts and Claude's replies are not recorded.

## Secrets

Each secret is replaced by a stand-in such as `[[omnilog:github-token:9f2c1ab04d3e]]`
before anything is written: in commands, descriptions, patterns, results, file names and
file contents. The same secret always gets the same stand-in, so you can follow it
through a session without seeing it. The code in it comes from a key that stays on your
machine, so nobody can test guesses against the log.

omnilog looks for known token formats, for values that their surroundings give away
(`password=`, `-u name:value`, an `Authorization` header), for long random text, and for
the values in your environment and `.env` files. **No such search is perfect.** An
ordinary word used as a password, with nothing nearby that says so, looks like any other
word. In a sealed test, 25 of 388 planted secrets got through
(1 of the 103 that are common in coding work). Treat the log as private: its folder is ignored by git.

## Tampering

Each record holds the hash of the one before and is signed with this machine's key.

| What somebody does                                                    | Noticed by                          |
| --------------------------------------------------------------------- | ----------------------------------- |
| edits, removes, adds, moves or repeats a record or a stored file      | the chain and the signatures        |
| cuts records off the end, or deletes the log or that note             | this machine's own note of the end  |
| changes omnilog's list of files, to hide a change                     | a mark in the log                   |
| switches logging off and on again                                     | a mark in the log at each switch    |
| uses or replaces this machine's key and notes, from the same account  | **only a fingerprint kept outside** |

So keep a fingerprint outside the machine. Put one line in `~/.claude/omnilog.local.md`:

```yaml
---
anchor: git
---
```

| `anchor:`                | Where the fingerprint goes after each response                                          |
| ------------------------ | --------------------------------------------------------------------------------------- |
| `git` or `git:<name>`    | the branch `omnilog-anchors` of the project's own remote. Protect it from force pushes. |
| `dir:<folder>`           | a file in a folder, such as a write-once share                                          |
| `https://...`            | sent as JSON with `curl`                                                                |
| `cmd:<command>`          | given to a command of yours                                                             |

It is sent from a separate process, so nobody waits for it. A project's own
`.claude/omnilog.local.md` can choose only `git`; the others work only from your own file,
because a repository's author must not be able to run commands on your machine.

## Replay

`omnilog replay --image <name>` puts the starting files into a new container without
network, runs the recorded commands again, and compares every file byte for byte. The
image must hold the tools that the session used.

Secrets are not needed: every place that held one gets the same stand-in value. A session
that depends on the value itself, such as one that writes down a password's length, needs it
back: `--secrets <file>`, such as the `.env` file. Each value is checked against its code in
the log.

A session that used the network, the clock or random numbers may end differently, and the
report names those commands. Changes that no recorded command made, such as your own edits
during the session, are put in place from the log; the report counts them.

omnilog sometimes removes harmless code that looks like a secret. The replayed command then
differs, and so may the result. In two sealed tests, 31 of 36 sessions that should replay
ended identical; 3 of the 5 others failed for this reason.

The commands really run. `--here` runs them on this machine, with your rights: use it only
on a machine that you can throw away.

## Settings

`.claude/omnilog.local.md` in a project, or `/omnilog-scope`:

| Setting                          | Effect                                                         |
| -------------------------------- | -------------------------------------------------------------- |
| `scope: per-project` (default)   | `.claude/.omnilog/log.jsonl` in the project                    |
| `scope: global`                  | one log for all projects, in `~/.claude/omnilog`               |
| `scope: off` or `enabled: false` | no logging here                                                |

The same settings in `~/.claude/omnilog.local.md` apply to every project that has none of
its own. `path:`, for the global log's place, works only there.

`OMNILOG_ENABLED=off` switches omnilog off everywhere. `OMNILOG_FILE` sets the log's path.

## Limits

- Not recorded or compared: `.git`, `node_modules`, `__pycache__`, virtual environments,
  the caches of pytest, mypy and ruff, and any folder marked as a cache with `CACHEDIR.TAG`.
- A command's changes outside the project folder are not seen, unless a file tool named
  the file.
- The contents of files over 16 MB are fingerprinted, not kept.
- Folders are not recorded as such, only the empty ones at the start of a session.
- When several calls run at once, a change is recorded with the first call that ends, and
  the record names the others.

## Coming from 1.x

Version 2 starts a new log. Your old Markdown log (`.claude/.omnilog/.omnilog.md` or
`omnilog.md`) is left exactly as it is. PowerShell is no longer needed.

## Development

Go 1.27, standard library only.

```bash
go test ./... && scripts/build.sh
```

`bin/` is built from source and committed, because a plugin has no install step. CI
rebuilds it and fails if one byte differs.
