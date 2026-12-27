# The log's format

`log.jsonl` holds one record per line, in printable ASCII. Other characters are written as
`\u` escapes, so nothing is lost.

```text
{ ...fields..., "prev":"<hash of the line above>", "hash":"<64 hex>", "sig":"<86 base64url>" }
```

- `hash` is the sha256 of every byte of the line before `,"hash":`.
- `sig` is an Ed25519 signature of the text `omnilog2:` followed by the hash. The public key
  is in the first record.
- The first record's `prev` is 64 zeros. If an older log with another key stood there, or a
  copy of a log that goes on elsewhere, it is kept beside the new one, and `info.after` names
  it and its end. `info.gone` names a log that stood there and is not there any more.

You can check a line with nothing but sha256: there is no canonical form to rebuild.

## Fields

| Field                                       | Meaning                                                                                                                                          |
| ------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `v`, `seq`, `ts`                            | format version, record number from 0, time in UTC                                                                                                |
| `event`                                     | see below                                                                                                                                        |
| `session`, `agent`, `agent_type`, `model`   | who; `agent` is `main` or a subagent's id                                                                                                        |
| `call`, `tool`, `cwd`, `input`              | the call's id, tool, folder and true input                                                                                                       |
| `ok`, `result`, `ms`                        | how it ended                                                                                                                                     |
| `files`                                     | what changed: `path`, `before`, `after` (content names; a missing one means "no file"), `mode`, `bytes`, `unstored` (too large, only fingerprinted), `unread` (changed, but could not be opened) |
| `overlap`                                   | other calls that were running, so that a change may be theirs                                                                                    |
| `secrets`                                   | what was removed: `id`, `kind`, `n`                                                                                                              |
| `info`                                      | details of the event                                                                                                                             |
| `broke`                                     | omnilog found the log other than it had left it; says how                                                                                        |
| `torn`                                      | the sha256 of a half-written line just above, left by a crash                                                                                    |

A text over 4 KB is stored beside the log and replaced by `{"$object":"<sha256>","bytes":n}`.

| Event                                       | When                                                                                                                                           |
| ------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `log.open`                                  | the log is made; `info` has its name and public key                                                                                            |
| `log.break`                                 | the log's end was not where this machine left it                                                                                               |
| `log.moved`                                 | the log goes on at another place; `info.gone` names the log that stood there                                                                     |
| `log.files`                                 | `info.tree` lists the files of a project that omnilog has no list of yet                                                                       |
| `late`                                      | an event that could not be written when it happened, with the reason                                                                           |
| `log.off`, `log.on`                         | logging was switched off, or on again                                                                                                          |
| `session.start`, `session.end`              | `info.tree` names the list of all files at that moment                                                                                         |
| `call.start`, `call.end`                    | around each tool call                                                                                                                          |
| `change`                                    | files changed while no recorded call explains it: a person, or a background command                                                             |
| `agent.end`                                 | a subagent finished                                                                                                                            |
| `response`                                  | a reply ended; `info.output_tokens` is the real count, and `info.unrecorded` lists calls that Claude Code's transcript has and the log has not |

## Beside the log

| In `.claude/.omnilog/`           | Holds                                                          |
| -------------------------------- | -------------------------------------------------------------- |
| `objects/`                       | file contents and long texts, secrets removed, named by sha256 |
| `index-*`, `open.json`, `lock`   | working notes, no secrets. A removed `index-*` is reported: it could hide a change |

| In `~/.claude/omnilog/`          | Holds                                                            |
| -------------------------------- | ---------------------------------------------------------------- |
| `key`                            | this machine's key, for signatures and for the codes of secrets  |
| `heads/`                         | where each log last ended                                        |
| `seen`                           | keyed codes of secrets found before, never the secrets           |
| `errors.log`                     | omnilog's own failures                                           |

## Stand-ins

`[[omnilog:<kind>:<id>]]`, where `id` is the first 12 hex digits of
HMAC-SHA256(machine key, secret).
