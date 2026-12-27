---
name: omnilog-scope
description: Choose where omnilog writes (per-project / global / off) for this project.
---

Ask the user which logging scope they want for this project, then write
`.claude/omnilog.local.md` accordingly. Use AskUserQuestion with these options:

- **per-project** (default): log to `.claude/.omnilog/log.jsonl` in this repo. The
  file and its self-ignoring folder are created on the first logged action.
- **global**: log to one shared file across all projects. Ask for a path; default to
  `~/.claude/omnilog/global.jsonl` (leave `path:` out) if they have no preference.
- **off**: disable omnilog for this project.

Write the file as YAML frontmatter, e.g. for global:

    ---
    scope: global
    path: /home/<name>/logs/agents.jsonl
    ---

For per-project or off, write just the `scope:` line (omit `path:`). Then remind the
user that the change takes effect with the next tool call, that switching an existing log
off or on leaves a mark in it, and that `.claude/*.local.md` is git-ignored.
