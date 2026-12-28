#!/bin/sh
# Records one real Claude Code session on a copy of a source tree, with the plugin loaded.
#   record.sh <source folder> <work folder> <plugin root> <prompt file>
# The work folder is a fresh git repository, so git commands behave as in a clone.
# Beside it stay copies of what the log does not hold on purpose: .git, and the folders of
# installed packages and caches that were there before the session began.
set -eu
src=$1 work=$2 plugin=$3 prompt=$4
rm -rf "$work" "$work.git-at-start" "$work.unwatched-at-start"
mkdir -p "$(dirname "$work")" && cp -r "$src" "$work"
cd "$work"
if [ ! -d .git ]; then
  git init -q .
  # A signature needs a private key, which no replay has.
  git config commit.gpgsign false && git config tag.gpgsign false
  git add -A && git -c user.name=t -c user.email=t@localhost commit -qm "start"
fi
cp -r .git "$work.git-at-start"
find . -mindepth 1 \( -path ./.git -prune -o -type d \( -name node_modules -o -name __pycache__ -o -name .tox -o -name .nox \) -prune -print \
  -o -name CACHEDIR.TAG -printf '%h\n' -o -name pyvenv.cfg -printf '%h\n' \) | while IFS= read -r d; do
  mkdir -p "$work.unwatched-at-start/$(dirname "$d")" && cp -a "$d" "$work.unwatched-at-start/$(dirname "$d")/"
done
# --setting-sources project: the machine's own hooks and plugins stay out of the session.
exec timeout "${LIMIT:-900}" claude -p "$(cat "$prompt")" --model "${MODEL:-sonnet}" \
  --plugin-dir "$plugin" --setting-sources project --strict-mcp-config \
  --dangerously-skip-permissions --max-turns "${TURNS:-60}"
