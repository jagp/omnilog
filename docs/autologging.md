# Autologging — Claude Code Hook Schema (Verified Reference)

Purpose: ground omnilog in facts, not guesses. This captures
what a hook actually receives and what it can reliably produce, verified against the
official docs **and** against this machine's live transcript JSONL.

Legend: **[VERIFIED]** = confirmed by inspecting a real transcript on this machine ·
**[DOCS]** = stated in official docs · **[UNVERIFIED]** = claimed but not confirmed; do not rely on.

---

## 1. Hook events and their stdin payloads

Every hook is invoked with a JSON object on **stdin**. All events include these
common fields **[DOCS]**:

| Field             | Meaning                                          |
| ----------------- | ------------------------------------------------ |
| `session_id`      | Unique session identifier                        |
| `transcript_path` | Absolute path to the conversation JSONL (see §2) |
| `cwd`             | Working directory when the hook fired            |
| `hook_event_name` | The event that triggered the hook                |

Newer fields also appear on many events: `prompt_id`, `permission_mode`, `effort`, and,
inside subagents, `agent_id`/`agent_type`. Tool events carry `tool_use_id`. **[DOCS]**

Event-specific fields **[DOCS]**:

| Event                | Extra fields                                                                                    | Matcher filters on             | Notes                                                    |
| -------------------- | ----------------------------------------------------------------------------------------------- | ------------------------------ | -------------------------------------------------------- |
| `PreToolUse`         | `tool_name`, `tool_input`                                                                       | tool name (e.g. `Edit\|Write`) | Can block a tool call                                    |
| `PostToolUse`        | `tool_name`, `tool_input`, `tool_response`, `duration_ms`                                       | tool name                      | Fires only when a tool call **succeeds**                 |
| `PostToolUseFailure` | `tool_name`, `tool_input`, `error`, `is_interrupt`                                              | tool name                      | Fires when a tool call fails; `error` may echo raw input |
| `UserPromptSubmit`   | `prompt`                                                                                        | —                              | stdout **is** injected into context                      |
| `SessionStart`       | `source` (`startup`\|`resume`\|`clear`\|`compact`\|`fork`)                                      | `source`                       | stdout **is** injected into context                      |
| `SessionEnd`         | `reason` (`clear`\|`resume`\|`logout`\|`prompt_input_exit`\|`other`)                            | `reason`                       |                                                          |
| `Stop`               | `stop_hook_active`, `last_assistant_message`                                                    | — (always fires)               | Once per response; **not** on user interrupt             |
| `StopFailure`        | `error` (`rate_limit`, `overloaded`, ...)                                                       | `error`                        | Replaces `Stop` when an API error ends the turn          |
| `SubagentStop`       | `stop_hook_active`, `agent_id`, `agent_type`, `agent_transcript_path`, `last_assistant_message` | —                              | Once per subagent finish                                 |

The docs also warn that the transcript "isn't guaranteed to include the final message at
Stop time on all versions" **[DOCS]**. In a sweep of 614 real turns, the transcript
walk agreed with an independent reference every time, so this has not been observed
here **[VERIFIED]**.

`stop_hook_active` is a loop guard: it is `true` when the Stop hook already forced a
continuation. Only relevant if the hook **blocks** (exit 2). A pure logging hook that
always exits 0 cannot loop, so it can ignore this field. **[DOCS]**

---

## 2. Transcript structure and token cost **[VERIFIED]**

`transcript_path` points to a JSONL file — **one line per content block**, not per
message. An assistant reply that thinks, writes text, then calls two tools produces
**four** lines.

Assistant lines carry a message-level `usage` object. Observed shape on this machine:

```json
"usage": {
  "input_tokens": 10,
  "cache_creation_input_tokens": 9893,
  "cache_read_input_tokens": 16301,
  "output_tokens": 301,
  "server_tool_use": { "web_search_requests": 0, "web_fetch_requests": 0 },
  "service_tier": "standard",
  "cache_creation": { "ephemeral_1h_input_tokens": 9893, "ephemeral_5m_input_tokens": 0 }
}
```

`usage` key set: `input_tokens`, `output_tokens`, `cache_read_input_tokens`,
`cache_creation_input_tokens`, `cache_creation` (nested), `server_tool_use` (nested),
`service_tier`, `inference_geo`, `iterations`, `speed`. Two keys were added later:
`output_tokens_details` (CLI 2.1.229+) and `fallback_credit` (2.1.285+). A few lines
omit `iterations`/`server_tool_use`/`speed`; `output_tokens` has never been missing.
Path is `.message.usage`; `requestId` is top-level on the line.

### The gotcha that breaks naive implementations

All content-block lines from a single API request **share one `requestId` and repeat
the identical `usage`**. Example: lines with `requestId: req_011CcG...` appeared 4×,
each reporting `output_tokens: 301`. Across the 10-transcript sample, assistant lines
outnumbered distinct requests roughly 2–3×. Summing `output_tokens` across raw lines
multi-counts by the number of content blocks.

**Subagent transcripts differ.** In `subagents/agent-*.jsonl`, about half of the
multi-line requests hold _streaming partials_: early lines carry a small, provisional
`output_tokens` and `stop_reason: null`, and only the **last** line holds the true value.
Main transcripts showed no partials (0 of 2,373 multi-line requests). Any subagent cost
must keep the last line per `requestId`. The main walk already does, because it runs
backward and keeps the first line it meets. **[VERIFIED]**

**Correct rule for a turn's token cost:**

1. Read the JSONL, walk backward from the end.
2. Keep only lines where top-level `type == "assistant"`. Real transcripts are full of
   non-message lines (`attachment`, `file-history-snapshot`, `system`, `api-request`,
   `api-request-blob`, `cost-state`, `tools-used`, and many more — the set grows with
   each CLI release). Skip anything that isn't `user` or `assistant`. Note that
   `api-request-blob` has a top-level `message` key, so test `type` before `.message`.
3. **Exclude `message.model == "<synthetic>"`.** These are locally injected messages
   (API-error notices and the like), not billed API calls. They carry 0 tokens, so the
   rule is about correctness, not inflation.
4. Collect assistant lines until the turn's prompt. Two kinds of user line are
   **mid-turn** and must be stepped over:
   - `tool_result` lines (`message.content[0].type == "tool_result"`);
   - `isMeta: true` lines written while a tool call is still open, such as a skill body
     injected after a `Skill` call. "Open" means the nearest earlier message is a
     `tool_result` or an assistant line holding a `tool_use`. Only 43 of the 53 mid-turn
     `isMeta` lines observed carry `sourceToolUseID`, so that field alone is not enough.
     An `isMeta` line after a _finished_ reply (a peer or task notification) opens a new
     turn and ends the walk.

   Stopping at every non-`tool_result` user line undercounted 46 of 614 real turns.

5. **Deduplicate by `requestId`** (one usage record per API request).
6. Sum `output_tokens` (and, if wanted, `input_tokens` + cache fields) across the distinct requests.

A single user turn spans **multiple** `requestId`s — one per tool-use step — so the
turn cost is the sum over all of them, not just the final wrap-up message.

**Empty-turn edge case:** a transcript can contain **zero** assistant lines (aborted /
interrupted turn — seen in the sample). When no assistant usage can be computed, **omit
the token-cost field entirely** (write `<actionType>`, never `:0` or a placeholder) and
still exit 0 — never divide-by-zero or crash.

### Cross-transcript verification **[CROSS-VERIFIED]**

Originally checked on 10 transcripts (CLI 2.1.118–2.1.191). Re-checked on 2026-10-29 on
all 65 main transcripts and 225 subagent files on this machine:

| Aspect                     | Result                                                                                     |
| -------------------------- | ------------------------------------------------------------------------------------------ |
| CLI versions sampled       | 22 releases, 2.1.222 → 2.1.314 (older ones are no longer on disk)                          |
| Models sampled             | opus-5-5, opus-5, fable-5, sonnet-5-5, sonnet-5, haiku-5-5, haiku-4-5, `<synthetic>`       |
| `usage` key set            | stable core; two keys added (see above)                                                    |
| `usage` path               | `.message.usage` (nested), consistent                                                      |
| Multi-line-per-`requestId` | about 2.75 lines per request; identical `usage` in main transcripts                        |
| Subagent turns             | separate files (`<session>/subagents/`), `isSidechain: true`; never in the main transcript |
| Hook vs. reference         | 0 mismatches on 78 hook runs over real turns, including all 46 the old rule got wrong      |
| Fixtures                   | stored under `evals/fixtures/*.jsonl` (raw) + `evals/readable/*.md` (digest)               |

### Stability caveat

The transcript format is not a documented interface. The current hooks pages describe
the transcript as written asynchronously (it "may lag the in-memory conversation") but
no longer state that it is internal. The mid-turn `isMeta` lines above show the format
does change between releases. A logging hook should
fail soft — on any parse failure or schema mismatch, **omit the token-cost field
entirely** (never a placeholder value) rather than crash — and should not hard-assume field names.

---

## 3. `settings.json` registration **[DOCS]**

```json
{
  "hooks": {
    "Stop": [
      {
        "hooks": [{ "type": "command", "command": "<shell command>" }]
      }
    ]
  }
}
```

- Root `hooks` object → event-name keys → array of matcher groups.
- Each matcher group: optional `matcher` (string; regex/alternation for tool events) + `hooks` array.
- For `Stop` the `matcher` is meaningless (no tool to match) — omit it.
- For tool events, `"matcher": "Edit|Write"` selects which tools trigger the hook.
- The documented hook object is `{ "type": "command", "command": "<string>" }`.
  An `"args": [...]` array is also documented: it switches to exec form, with no shell.
  `timeout` defaults to 600s for command hooks. This plugin keeps the single command string.

---

## 4. How a hook is started

- **Exec form** (`command` + `args`) starts the program with no shell. `${CLAUDE_PLUGIN_ROOT}`
  is expanded in `command`, and spaces in the path need no quoting. **[VERIFIED]** on Linux
  with CLI 2.1.358.
- On Windows, starting `bin/omnilog` finds `bin/omnilog.exe`; on Mac and Linux it is a `sh`
  script that starts the build for that system. See the end-to-end test in `tests/e2e`.
- Shell form runs through Git Bash on Windows (or PowerShell without it) and `/bin/sh`
  elsewhere, which costs one more process. **[DOCS]**
- A hook inherits Claude Code's environment, credentials included. **[VERIFIED]** omnilog
  uses this to recognise those values, and never writes them.

### Payloads seen on 2.1.358 **[VERIFIED]**

- `PreToolUse` fires before the tool runs, with `tool_use_id`; the matching
  `PostToolUse` or `PostToolUseFailure` has the same id.
- `cwd` is the shell's folder at that moment, so it follows a `cd` in an earlier command.
- Inside a subagent, `agent_id` and `agent_type` are present; in the main agent they are not.
- `Bash` results: `stdout`, `stderr`, `interrupted`; a background command adds
  `backgroundTaskId` and returns at once.
- A command that exits non-zero gives `PostToolUseFailure` with `error: "Exit code N\n..."`.

---

## 5. Exit codes **[DOCS]**

| Exit  | Effect                                                                                        |
| ----- | --------------------------------------------------------------------------------------------- |
| `0`   | Success. For `Stop`, stdout is **not** injected into context.                                 |
| `2`   | Block. For `Stop`, forces Claude to continue (feeds stderr back). **Never use for a logger.** |
| other | Non-blocking error; first stderr line shown in transcript as a hook error.                    |

A logging hook should **always exit 0** and write to the file directly.

---

## 6. What omnilog 2 does with this

| Event                                | Records                                                             |
| ------------------------------------ | ------------------------------------------------------------------- |
| `SessionStart`                       | `session.start` with the list of all files                          |
| `PreToolUse`                         | `change` if files moved since the last look, then `call.start`      |
| `PostToolUse` / `PostToolUseFailure` | `call.end` with the result and the files that changed               |
| `SubagentStop`                       | `agent.end`                                                         |
| `Stop` / `StopFailure`               | `response` with the token cost of section 2 and any unrecorded call |
| `SessionEnd`                         | `session.end` with the list of all files                            |

A token count that cannot be computed is left out, never guessed. The code is in
`internal/hook`; the format is in [format.md](format.md).

Sources: `code.claude.com/docs/en/hooks.md`, `hooks-guide.md`, `sessions.md`, and direct
inspection of transcripts and hook payloads.
