#!/bin/sh
# Records one real Claude Code session on a copy of a source tree, with the plugin loaded.
#   record.sh <source folder> <work folder> <plugin root> <prompt file>
# The work folder is a fresh git repository, so git commands behave as in a clone.
set -eu
src=$1 work=$2 plugin=$3 prompt=$4
rm -rf "$work" && mkdir -p "$(dirname "$work")" && cp -r "$src" "$work"
cd "$work"
if [ ! -d .git ]; then
  git init -q . && git add -A && git -c user.name=t -c user.email=t@localhost commit -qm "start"
fi
cp -r .git "$work.git-at-start"
# --setting-sources project: the machine's own hooks and plugins stay out of the session.
exec timeout "${LIMIT:-900}" claude -p "$(cat "$prompt")" --model "${MODEL:-sonnet}" \
  --plugin-dir "$plugin" --setting-sources project --strict-mcp-config \
  --dangerously-skip-permissions --max-turns 60
