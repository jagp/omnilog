# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this repo is

omnilog is a **Claude Code plugin**: a trustworthy record of what a coding agent did. Hooks
write signed, chained records of every tool call to `.claude/.omnilog/log.jsonl`; the same
program verifies, shows and replays them. Go, standard library only. The programs in `bin/`
are built from the source and committed, because a plugin has no install step.

It is published through the **InterfaceLayer** marketplace (`jagp/interface-layer`),
which pins each plugin to a release tag + commit. This repo ships no `marketplace.json`.

**Logging is done by hooks, not by you.** Never hand-write, edit, or backfill the log: any
change to it is reported as tampering. Its folder ignores itself in git.

## Commands

```bash
go test ./...                          # all tests; need git, no network
go test ./internal/redact -run Name    # one test
scripts/build.sh                       # rebuild bin/ (do this before committing Go changes)
python3 tests/speed.py bin/omnilog     # what a tool call waits for
trunk check && trunk fmt               # linters
```

CI runs the tests on Windows, Mac and Linux and rebuilds `bin/` to compare it byte for byte.

## Where things are

| Path                | What                                                                       |
| ------------------- | -------------------------------------------------------------------------- |
| `hooks/hooks.json`  | which events call `bin/omnilog hook` (exec form: no shell)                 |
| `bin/omnilog`       | launcher for Mac and Linux; Windows finds `omnilog.exe`                    |
| `internal/hook`     | one hook event -> records                                                  |
| `internal/redact`   | removing secrets                                                           |
| `internal/ledger`   | the format, appending, verifying                                           |
| `internal/watch`    | which files changed since the last look                                    |
| `internal/store`    | file contents by sha256                                                    |
| `internal/machine`  | the key and notes in `~/.claude/omnilog`                                   |
| `internal/scope`    | settings and where the log goes                                            |
| `internal/anchor`   | the fingerprint outside the machine                                        |
| `internal/replay`   | running a session again                                                    |
| `cmd/wasm`          | the same engine for the try-it page                                        |
| `evals/sessions`    | record and replay real sessions                                            |

`docs/format.md` is the log's format. `docs/autologging.md` is the verified reference for hook
payloads and transcripts (claims tagged VERIFIED / DOCS / UNVERIFIED): read it before touching
the parsers, and keep its tags honest.

## Rules that must hold

- **A hook always exits 0, prints nothing and never throws.** Failures go to
  `~/.claude/omnilog/errors.log`.
- **Nothing reaches the disk before `redact` has seen it.** That includes file contents, file
  names, results and error texts.
- **The true command is recorded, with secrets removed.** Never only a description.
- **Append-only.** No record is ever rewritten, not even a wrong one.
- **Under 50 ms per tool call**, both hooks together. Each hook is a new process: no work at
  package level, no compiled regular expressions at start.
- **Say what is not known.** A token count that cannot be computed is left out. A replay that
  could not run a step says so.
- **A repository's own settings may not run anything** or choose a place outside its own git
  remote.
- The log resolves into the calling project, never into the plugin's own folder.

## Conventions

- **git-flow**: `develop` is the default branch, `main` is releases; prefixes `feature/`,
  `release/`, `hotfix/`, `bugfix/`. PRs target `develop`.
- **Versions**: SemVer, in `plugin.json` and `cmd/omnilog/main.go`, with a `CHANGELOG.md` entry
  (Keep a Changelog). A release is merged to `main` and tagged `vX.Y.Z`; then the entry in
  `jagp/interface-layer` gets the new `version`, `ref` and `sha`.
- **Slash commands** (`commands/*.md`) need `name:` and `description:` frontmatter.
- Fake secrets in tests are put together from pieces, so that secret scanners stay quiet.
